import {
  acquireDocumentEditLease,
  approvePairedDevice,
  approveWindowClose,
  appStatus,
  closeDocumentSession,
  discardDocumentDraft,
  DPOP_DEVICE_REVOKED_ERROR_MESSAGE,
  forceOverwriteDocumentSession,
  formatFriendlyAuthError,
  formatIpcError,
  getDisplayProtectionStatus,
  getSecurityPosture,
  isDpopDeviceRevokedError,
  isDraftAccessRevokedError,
  isForbiddenError,
  isIdentityVerificationError,
  isSessionEndedError,
  isSessionRefreshAuthError,
  isStorageConflictError,
  isWorkspaceIntegrityError,
  isWorkspaceKeysStaleError,
  listAccountDevices,
  listDocumentAccess,
  listRecoverableDrafts,
  lockSession,
  login,
  logout,
  moveWorkspaceItem,
  onDisplayProtectionStatus,
  onSessionLocked,
  onSessionPurged,
  onWindowCloseRequested,
  openDocumentSession,
  parseIpcError,
  refreshSession,
  releaseDocumentEditLease,
  reloadDocumentSession,
  restoreDocumentDraft,
  revokeAccountDevice,
  revokeDocumentAccess,
  rotateWorkspaceWkek,
  saveDocumentAsCopy,
  saveDocumentDraft,
  sessionState,
  setWindowFullscreen,
  shareDocumentWithUser,
  unlockVault,
  verifyDisplayProtection,
  verifyTotp,
  WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
  type AppStatusDto,
  type DesktopSecurityPostureDto,
  type DisplayProtectionSnapshotDto,
  type DocumentEditLeaseDto,
  type DraftEditorKind,
  type ForceOverwriteDocumentSessionResponseDto,
  type OpenDocumentSessionDto,
  type RecoverableDraftSummaryDto,
  type RestoreDocumentDraftResponseDto,
  type RevokeAccountDeviceResponseDto,
  type SessionPurgeEventDto,
  type SessionStateDto,
  type WorkspaceItemKind,
} from "./ipc";
import "./conflictResolution.css";
import "./devicesSettingsPanel.css";
import "./draftRecovery.css";
import "./editLeaseModal.css";
import "./editorSaveControls.css";
import "./editorViewport.css";
import "./lokEditor.css";
import "./markdownWiki.css";
import "./moveModal.css";
import "./shareModal.css";
import "./tabWorkspace.css";
import "./viewerPanel.css";
import "./watermarkOverlay.css";
import "./workspaceBrowser.css";
import "./workspaceKeyRefreshModal.css";
import {
  classifyReloadSessionResponse,
  OVERWRITE_CONFLICT_RACED_MESSAGE,
  OverwriteConflictConfirmModalController,
  RELOAD_MOUNT_FAILED_RECOVERY_MESSAGE,
  resolveAutosaveEditorKind,
  shouldAttachMarkdownContent,
} from "./conflictResolution";
import { DevicesSettingsPanelController } from "./devicesSettingsPanel";
import {
  detectDraftLiveVersionConflict,
  DraftAutosaveManager,
  DraftConflictConfirmModalController,
  renderDocumentRecoveryBanner,
  type DraftAutosaveStatusSnapshot,
} from "./draftAutosave";
import {
  EditLeaseModalController,
  formatEditLeaseHolderLabel,
} from "./editLeaseModal";
import {
  MoveModalController,
  type MoveItemTarget,
} from "./moveModal";
import {
  ShareModalController,
  type ShareDocumentTarget,
} from "./shareModal";
import {
  WorkspaceKeyRefreshModalController,
  type WorkspaceKeyRefreshTarget,
} from "./workspaceKeyRefreshModal";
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
  formatLogoutFeedback,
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
  EditorViewportController,
  getActiveEditorDocumentId,
  getBlockedEditorDocumentId,
  getPendingEditorDocumentId,
  lockEditorViewportFailClosed,
  mountEditorViewportWatermark,
  syncEditorWatermarkError,
  syncEditorWatermarkSpec,
  triggerActiveEditorSave,
  wipeEditorViewportForPurge,
} from "./editorViewport";
import {
  classifyTabWorkspaceShortcut,
  deriveTabIconKind,
  FILES_TAB_ID,
  TabWorkspaceManager,
  type DocumentTabDescriptor,
  type TabEditLeasePresence,
} from "./tabWorkspace";
import { getSharedPrintAndDlpCoordinator } from "./viewerDlp";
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
  canRefreshSession,
  evaluateProtectionHealth,
  formatFriendlySyncStatus,
  formatSessionStatusSummary,
  formatWorkspaceShortLabel,
  normalizeFolderPath,
  rewritePathAfterRenameOrMove,
  SESSION_AUTO_REFRESH_INTERVAL_MS,
  shouldAttemptSilentSessionRefresh,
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
  errorActionKind: "refresh_workspace_keys" | null;
  errorWorkspaceId: string | null;
  verificationAlertCode: string | null;
  busy: boolean;
  sessionRefreshInFlight: boolean;
  sessionRefreshFailed: boolean;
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
  errorActionKind: null,
  errorWorkspaceId: null,
  verificationAlertCode: null,
  busy: false,
  sessionRefreshInFlight: false,
  sessionRefreshFailed: false,
  theme: "light",
  settingsModalOpen: false,
  activeSettingsTab: "security",
};

let activeAuthWizardRefs: AuthWizardRefs | null = null;
let activeAlertHostEl: HTMLElement | null = null;
let activeProtectedPillEl: HTMLButtonElement | null = null;
let globalHubListenersAttached = false;
let inFlightSessionRefresh: Promise<boolean> | null = null;
let inFlightRefreshSessionId: string | null = null;
let inFlightRefreshNotifyManual = false;
let lastUserActivityMs = 0;
let sessionHealthTimerId: ReturnType<typeof setInterval> | null = null;

function detachInFlightSessionRefresh(): void {
  inFlightSessionRefresh = null;
  inFlightRefreshSessionId = null;
  inFlightRefreshNotifyManual = false;
  state.sessionRefreshInFlight = false;
}

function recordUserActivity(event?: Event): void {
  if (event && "isTrusted" in event && !event.isTrusted) {
    return;
  }
  lastUserActivityMs = Date.now();
}

function recordThrottledPointerActivity(event?: Event): void {
  if (event && "isTrusted" in event && !event.isTrusted) {
    return;
  }
  const now = Date.now();
  if (now - lastUserActivityMs >= 5000) {
    lastUserActivityMs = now;
  }
}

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

function canRotateWorkspaceKeysById(workspaceId: string | undefined): boolean {
  if (!workspaceId) {
    return false;
  }
  const tree = workspaceBrowser.getActiveTree();
  return (
    tree !== null &&
    tree.workspace_id === workspaceId &&
    tree.caller_can_rotate_wkek === true
  );
}

function resolveWorkspaceDisplayLabel(workspaceId: string): string {
  const tree = workspaceBrowser.getActiveTree();
  if (tree && tree.workspace_id === workspaceId && tree.display_name.trim()) {
    return tree.display_name.trim();
  }
  return formatWorkspaceShortLabel(workspaceId);
}

function resolveWorkspaceIdForDocumentSession(
  docId: string,
): string | undefined {
  const openDoc = state.session?.open_document_sessions.find(
    (d) => d.document_session_id === docId,
  );
  return openDoc?.workspace_id ?? workspaceBrowser.getActiveWorkspaceId() ?? undefined;
}

const shareModal = new ShareModalController({
  listDocumentAccess,
  shareDocumentWithUser,
  revokeDocumentAccess,
  runWithJitAuth,
  getDeviceId: () => workspaceBrowser.getActiveDeviceId(),
  getCurrentUserId: () => state.session?.user_id,
  onStateChanged: () => {
    render();
  },
  onToast: showToast,
  onSessionEnded: () => {
    void refreshSnapshot();
  },
  cancelJitPrompt: (reason) => {
    jitAuth.cancelActivePrompt(reason);
  },
  canRotateWorkspaceKeys: (workspaceId) =>
    canRotateWorkspaceKeysById(workspaceId),
  onRefreshWorkspaceKeys: (workspaceId) => {
    openWorkspaceKeyRefreshModalById(workspaceId);
  },
});

const moveModal = new MoveModalController({
  moveWorkspaceItem,
  runWithJitAuth,
  getDeviceId: () => workspaceBrowser.getActiveDeviceId(),
  getExpectedSessionId: () => state.session?.session_id,
  isDisplayProtectionBlocked: () => isDisplayProtectionBlocked(),
  onStateChanged: () => {
    render();
  },
  onToast: showToast,
  onMoveCompleted: async (result) => {
    await workspaceBrowser.handleMoveCompleted(result);
  },
  onSessionEnded: () => {
    void refreshSnapshot();
  },
  cancelJitPrompt: (reason) => {
    jitAuth.cancelActivePrompt(reason);
  },
  onRefreshWorkspaceKeys: (workspaceId) => {
    openWorkspaceKeyRefreshModalById(workspaceId);
  },
});

const keyRefreshModal = new WorkspaceKeyRefreshModalController({
  rotateWorkspaceWkek,
  runWithJitAuth,
  getDeviceId: () => workspaceBrowser.getActiveDeviceId(),
  getExpectedSessionId: () => state.session?.session_id,
  getCryptoPosture: () => describeCryptoPosture(state.session, state.status),
  isStepUpValid: () => jitAuth.isStepUpValid(),
  isDisplayProtectionBlocked: () => isDisplayProtectionBlocked(),
  onStateChanged: () => {
    render();
  },
  onToast: showToast,
  onRefreshCompleted: async (result) => {
    devicesSettingsPanel.markWorkspaceKeysRefreshed(result.workspace_id);
    state.verificationAlertCode = null;
    if (
      state.errorActionKind === "refresh_workspace_keys" &&
      (state.errorWorkspaceId === null ||
        state.errorWorkspaceId === result.workspace_id)
    ) {
      setBanner(state.notice, null);
    }
    for (const entry of openTabEntries.values()) {
      if (entry.kind === "viewer") {
        continue;
      }
      const entryWsId = resolveWorkspaceIdForDocumentSession(entry.docId);
      if (entryWsId === result.workspace_id || entryWsId === undefined) {
        entry.controller.clearStaleKeyError();
      }
    }
    if (result.superseded_manifest_conflict) {
      showToast(
        "Workspace keys were refreshed, but a concurrent workspace update was detected. Review recent file changes.",
        "warning",
      );
    }
    await workspaceBrowser.refreshWorkspaceTreeAfterKeyRefresh(
      result.workspace_id,
    );
    updateAmbientHealthDom();
    const remaining = devicesSettingsPanel.getAffectedStaleWorkspaceIds();
    if (remaining.length > 0) {
      showToast(
        `${remaining.length} more affected ${remaining.length === 1 ? "workspace still needs" : "workspaces still need"} encryption keys refreshed.`,
        "warning",
      );
    }
  },
  onVerificationAlert: (code) => {
    state.verificationAlertCode = code;
    updateAmbientHealthDom();
  },
  onSessionEnded: () => {
    void refreshSnapshot();
  },
  cancelJitPrompt: (reason) => {
    jitAuth.cancelActivePrompt(reason);
  },
});

const devicesSettingsPanel = new DevicesSettingsPanelController({
  listAccountDevices,
  revokeAccountDevice,
  approvePairedDevice,
  requestRootPassphrase: (actionContext) =>
    jitAuth.requestRootPassphrase(actionContext),
  runWithJitAuth,
  getSession: () => state.session,
  getDeviceId: () => workspaceBrowser.getActiveDeviceId(),
  getExpectedSessionId: () => state.session?.session_id,
  isDisplayProtectionBlocked: () => isDisplayProtectionBlocked(),
  resolveWorkspaceLabel: (workspaceId) =>
    resolveWorkspaceDisplayLabel(workspaceId),
  onStateChanged: () => {
    render();
  },
  onToast: showToast,
  onVerificationAlert: (code) => {
    state.verificationAlertCode = code;
    updateAmbientHealthDom();
  },
  onSelfDeviceRevoked: async (result) => {
    await handleSelfDeviceRevoked(result);
  },
  onDeviceRevoked: async (result) => {
    const activeWsId = workspaceBrowser.getActiveWorkspaceId();
    if (
      activeWsId &&
      result.affected_stale_workspace_ids.includes(activeWsId)
    ) {
      await workspaceBrowser.refreshWorkspaceTreeAfterKeyRefresh(activeWsId);
      updateAmbientHealthDom();
    }
  },
  onDeviceApproved: () => {
    if (
      state.verificationAlertCode &&
      isIdentityVerificationError({
        code: state.verificationAlertCode,
        message: "",
      })
    ) {
      state.verificationAlertCode = null;
      updateAmbientHealthDom();
    }
  },
  onRefreshAffectedWorkspaces: (workspaceIds, focusWorkspaceId) => {
    if (!isWorkspaceUnlocked() || isDisplayProtectionBlocked()) {
      return;
    }
    const targetId = focusWorkspaceId ?? workspaceIds[0];
    if (!targetId) {
      return;
    }
    devicesSettingsPanel.teardown("refresh_affected_workspaces", {
      preserveAffectedWorkspaces: true,
    });
    state.settingsModalOpen = false;
    clearAuthSecretInputs();
    openWorkspaceKeyRefreshModalById(targetId);
  },
  onSessionEnded: () => {
    void refreshSnapshot();
  },
  cancelJitPrompt: (reason) => {
    jitAuth.cancelActivePrompt(reason);
  },
});

function teardownKeyAndDevicePanels(reason: string): void {
  keyRefreshModal.close(reason);
  devicesSettingsPanel.teardown(reason);
}

const printDlpCoordinator = getSharedPrintAndDlpCoordinator();

type OpenDocumentTabEntry =
  | {
      kind: "lok";
      docId: string;
      controller: LokEditorController;
      paneEl: HTMLElement;
    }
  | {
      kind: "wiki";
      docId: string;
      controller: MarkdownWikiController;
      paneEl: HTMLElement;
    }
  | {
      kind: "viewer";
      docId: string;
      controller: SecureViewerController;
      paneEl: HTMLElement;
    }
  | {
      kind: "editor";
      docId: string;
      controller: EditorViewportController;
      wrapperEl: HTMLElement;
      paneEl: HTMLElement;
    };

const openTabEntries = new Map<string, OpenDocumentTabEntry>();
const perTabWatermarks = new Map<string, MountedViewerWatermarkEntry>();
const inFlightDocumentOpens = new Map<string, Promise<boolean>>();
const inFlightDraftRestores = new Set<string>();
const inFlightDraftDiscards = new Set<string>();
const inFlightConflictResolutions = new Set<string>();
let globalTeardownGeneration = 0;
let workspaceSwitchGeneration = 0;

interface TabRecoveryBannerState {
  mode: "available" | "post_restore_conflict";
  draft: RecoverableDraftSummaryDto;
  liveVersionChanged: boolean;
  busy: boolean;
  error: string | null;
}

const tabRecoveryState = new Map<string, TabRecoveryBannerState>();
const draftConflictModal = new DraftConflictConfirmModalController(() => {
  render();
});
const overwriteConflictModal = new OverwriteConflictConfirmModalController(
  () => {
    render();
  },
  {
    cancelJitPrompt: (reason) => {
      jitAuth.cancelActivePrompt(reason);
    },
  },
);
const editLeaseModal = new EditLeaseModalController(
  () => {
    render();
  },
  {
    cancelJitPrompt: (reason) => {
      jitAuth.cancelActivePrompt(reason);
    },
  },
);

function resolveDraftEditorKindForEntry(
  entry: OpenDocumentTabEntry,
): DraftEditorKind | null {
  if (entry.kind === "editor") {
    return "Basic";
  }
  if (entry.kind === "lok") {
    return "RichOffice";
  }
  if (entry.kind === "wiki") {
    return "MarkdownWiki";
  }
  return null;
}

function applyDraftStatusToTab(
  docId: string,
  snapshot: DraftAutosaveStatusSnapshot,
): void {
  tabWorkspace.updateTabMeta(docId, {
    hasLocalDraft: snapshot.hasLocalDraft,
  });
  const entry = openTabEntries.get(docId);
  if (!entry) {
    return;
  }
  if (entry.kind === "editor") {
    entry.controller.setDraftStatus(snapshot);
  } else if (entry.kind === "lok") {
    entry.controller.setDraftStatus(snapshot);
  } else if (entry.kind === "wiki") {
    entry.controller.setDraftStatus(snapshot);
  }
}

const draftAutosave = new DraftAutosaveManager({
  saveDocumentDraft,
  getSession: () => state.session,
  isDisplayProtectionBlocked,
  isTabOpen: (docId) => openTabEntries.has(docId),
  onStatusChanged: (docId, snapshot) => {
    applyDraftStatusToTab(docId, snapshot);
  },
  onSessionEnded: () => {
    void refreshSnapshot();
  },
});

function registerAutosaveForTab(
  doc: OpenDocumentSessionDto,
  entry: OpenDocumentTabEntry,
  initialHasLocalDraft = false,
  editorKindOverride?: DraftEditorKind,
): void {
  if (doc.access_mode !== "editable" || entry.kind === "viewer") {
    return;
  }
  const { editorKind, includeMarkdownContent } = resolveAutosaveEditorKind(
    entry.kind,
    editorKindOverride,
  );
  const docId = doc.document_session_id;
  draftAutosave.registerDocument(
    {
      documentSessionId: docId,
      workspaceId: doc.workspace_id,
      resourceId: doc.resource_id,
      editorKind,
      isEditable: () =>
        entry.kind === "wiki"
          ? entry.controller.getMode() === "editable"
          : entry.kind === "lok"
            ? !entry.controller.isReadOnly()
            : entry.kind === "editor"
              ? !entry.controller.isReadOnly()
              : false,
      isDirty: () => {
        if (entry.kind === "editor") {
          return entry.controller.isDirty();
        }
        if (entry.kind === "lok") {
          return entry.controller.isDocumentDirty();
        }
        return entry.controller.isDocumentDirty();
      },
      isBusy: () =>
        inFlightDraftRestores.has(entry.docId) ||
        inFlightDraftDiscards.has(entry.docId) ||
        inFlightConflictResolutions.has(entry.docId) ||
        entry.controller.isBusy(),
      ...(includeMarkdownContent && entry.kind === "wiki"
        ? { getMarkdownContent: () => entry.controller.getDraftText() }
        : {}),
    },
    { initialHasLocalDraft },
  );
}

function clearTabRecoveryState(docId: string): void {
  tabRecoveryState.delete(docId);
  tabWorkspace.setTabRecoveryBanner(docId, null);
}

function handleDocumentFullSaveCompleted(docId: string): void {
  const entry = openTabEntries.get(docId);
  const stillDirty =
    entry && entry.kind !== "viewer"
      ? entry.kind === "wiki" || entry.kind === "lok"
        ? entry.controller.isDocumentDirty()
        : entry.controller.isDirty()
      : false;
  if (stillDirty) {
    draftAutosave.setConflictPaused(docId, false);
    draftAutosave.setHasLocalDraft(docId, false);
    clearTabRecoveryState(docId);
    draftAutosave.notifyContentEdited(docId);
    tabWorkspace.updateTabMeta(docId, { dirty: true, hasLocalDraft: false });
    void workspaceBrowser.refreshRecoverableDrafts();
    return;
  }
  draftAutosave.markCleanAndClear(docId, { clearLocalDraftFlag: true });
  clearTabRecoveryState(docId);
  tabWorkspace.updateTabMeta(docId, { dirty: false, hasLocalDraft: false });
  void workspaceBrowser.refreshRecoverableDrafts();
}

function renderTabRecoveryBanner(docId: string): void {
  const recovery = tabRecoveryState.get(docId);
  if (!recovery || !openTabEntries.has(docId)) {
    tabWorkspace.setTabRecoveryBanner(docId, null);
    return;
  }
  const banner = renderDocumentRecoveryBanner({
    mode: recovery.mode,
    draftSavedAt: recovery.draft.saved_at ?? recovery.draft.updated_at,
    liveVersionChanged: recovery.liveVersionChanged,
    busy: recovery.busy,
    error: recovery.error,
    onRestore: () => {
      handleRestoreTabDraftClick(docId);
    },
    onDiscard: () => {
      void handleDiscardTabDraft(docId);
    },
    onDismiss: () => {
      clearTabRecoveryState(docId);
    },
  });
  tabWorkspace.setTabRecoveryBanner(docId, banner);
}

async function probeRecoverableDraftForTab(
  doc: OpenDocumentSessionDto,
  expectedTeardownGen: number,
): Promise<void> {
  if (doc.access_mode !== "editable" || isDisplayProtectionBlocked()) {
    return;
  }
  const sess = state.session;
  if (!sess || sess.status !== "authenticated" || !sess.session_id) {
    return;
  }
  const expectedSessionId = sess.session_id;
  const docId = doc.document_session_id;
  try {
    const res = await listRecoverableDrafts({
      workspace_id: doc.workspace_id,
      resource_id: doc.resource_id,
      device_id: workspaceBrowser.getActiveDeviceId(),
      expected_session_id: expectedSessionId,
    });
    if (
      expectedTeardownGen !== globalTeardownGeneration ||
      isDisplayProtectionBlocked() ||
      state.session?.status !== "authenticated" ||
      state.session.session_id !== expectedSessionId ||
      !openTabEntries.has(docId)
    ) {
      return;
    }
    const matching = res.drafts.find(
      (d) =>
        d.workspace_id === doc.workspace_id && d.resource_id === doc.resource_id,
    );
    if (!matching) {
      return;
    }
    const liveVersionChanged = detectDraftLiveVersionConflict(matching, doc);
    tabRecoveryState.set(docId, {
      mode: "available",
      draft: matching,
      liveVersionChanged,
      busy: false,
      error: null,
    });
    draftAutosave.setHasLocalDraft(docId, true);
    tabWorkspace.updateTabMeta(docId, { hasLocalDraft: true });
    renderTabRecoveryBanner(docId);
  } catch (err) {
    if (expectedTeardownGen !== globalTeardownGeneration) {
      return;
    }
    if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
      void refreshSnapshot();
    }
  }
}

function handleRestoreTabDraftClick(docId: string): void {
  const recovery = tabRecoveryState.get(docId);
  const entry = openTabEntries.get(docId);
  if (
    !recovery ||
    recovery.mode !== "available" ||
    recovery.busy ||
    !entry ||
    entry.kind === "viewer" ||
    entry.controller.isBusy() ||
    inFlightDraftRestores.has(docId) ||
    inFlightDraftDiscards.has(docId) ||
    inFlightConflictResolutions.has(docId) ||
    isDisplayProtectionBlocked()
  ) {
    return;
  }
  if (recovery.liveVersionChanged) {
    devicesSettingsPanel.teardown("draft_conflict_modal", {
      preserveAffectedWorkspaces: true,
    });
    state.settingsModalOpen = false;
    contextualModal.close();
    shareModal.close("draft_conflict_modal");
    moveModal.close("draft_conflict_modal");
    keyRefreshModal.close("draft_conflict_modal");
    overwriteConflictModal.close("draft_conflict_modal", false);
    editLeaseModal.close("draft_conflict_modal", false);
    const tab = tabWorkspace.getTab(docId);
    draftConflictModal.open({
      documentSessionId: docId,
      filename: tab?.filename ?? recovery.draft.original_filename ?? "Document",
      draftSavedAt: recovery.draft.saved_at ?? recovery.draft.updated_at,
      onConfirm: () => {
        draftConflictModal.close(false);
        void executeRestoreTabDraft(docId);
      },
      onCancel: () => {},
    });
    return;
  }
  void executeRestoreTabDraft(docId);
}

async function closeOrphanedRestoredDocumentBestEffort(
  resp: RestoreDocumentDraftResponseDto,
): Promise<void> {
  if (state.session?.status !== "authenticated") {
    return;
  }
  const orphanDocId = resp.document.document_session_id;
  if (resp.editor_kind === "RichOffice") {
    await closeOrphanedLokOnFailure(orphanDocId, true);
  } else {
    await closeOrphanedDocumentSessionBestEffort(orphanDocId);
  }
}

async function applyRestoredDraftInPlace(
  existingDocId: string,
  entry: Exclude<OpenDocumentTabEntry, { kind: "viewer" }>,
  resp: RestoreDocumentDraftResponseDto,
  restoreTeardownGen: number,
  expectedSessionId: string,
): Promise<void> {
  const newDoc = resp.document;
  const newDocId = newDoc.document_session_id;
  const isRestoreContinuityValid = (): boolean =>
    restoreTeardownGen === globalTeardownGeneration &&
    !isDisplayProtectionBlocked() &&
    state.session?.status === "authenticated" &&
    state.session.session_id === expectedSessionId &&
    openTabEntries.get(newDocId) === entry;

  const failInPlaceRestore = (errorMessage: string): void => {
    const current = tabRecoveryState.get(newDocId);
    if (current && openTabEntries.get(newDocId) === entry) {
      current.busy = false;
      current.error = errorMessage;
      renderTabRecoveryBanner(newDocId);
    }
  };

  // Rust closes `existingDocId` synchronously before returning a diverged `newDocId`.
  // Re-key all local tab, autosave, recovery, busy, and watermark tracking BEFORE
  // calling `refreshSnapshot(...)` so snapshot reconciliation does not purge the tab.
  if (newDocId !== existingDocId) {
    openTabEntries.delete(existingDocId);
    entry.docId = newDocId;
    openTabEntries.set(newDocId, entry);
    if (inFlightDraftRestores.has(existingDocId)) {
      inFlightDraftRestores.delete(existingDocId);
      inFlightDraftRestores.add(newDocId);
    }
    if (inFlightDraftDiscards.has(existingDocId)) {
      inFlightDraftDiscards.delete(existingDocId);
      inFlightDraftDiscards.add(newDocId);
    }
    if (inFlightConflictResolutions.has(existingDocId)) {
      inFlightConflictResolutions.delete(existingDocId);
      inFlightConflictResolutions.add(newDocId);
    }
    destroyPerTabWatermark(existingDocId, true);
    watermarkCoordinator.clearDocument(existingDocId);
    if (entry.kind === "lok" && resp.lok_session) {
      watermarkCoordinator.setVerifiedSpec(
        newDocId,
        resp.lok_session.watermark_spec,
      );
    }
    const prevRecovery = tabRecoveryState.get(existingDocId);
    tabRecoveryState.delete(existingDocId);
    if (prevRecovery) {
      tabRecoveryState.set(newDocId, prevRecovery);
    }
    draftAutosave.rekeyDocument(
      existingDocId,
      {
        documentSessionId: newDocId,
        workspaceId: newDoc.workspace_id,
        resourceId: newDoc.resource_id,
        editorKind:
          resolveDraftEditorKindForEntry(entry) ?? resp.editor_kind,
        isEditable: () =>
          entry.kind === "wiki"
            ? entry.controller.getMode() === "editable"
            : newDoc.access_mode === "editable",
        isDirty: () =>
          entry.kind === "editor"
            ? entry.controller.isDirty()
            : entry.controller.isDocumentDirty(),
        isBusy: () =>
          inFlightDraftRestores.has(entry.docId) ||
          inFlightDraftDiscards.has(entry.docId) ||
          inFlightConflictResolutions.has(entry.docId) ||
          entry.controller.isBusy(),
        ...(entry.kind === "wiki"
          ? { getMarkdownContent: () => entry.controller.getDraftText() }
          : {}),
      },
      { preserveHasLocalDraft: true },
    );
    tabWorkspace.rekeyTab(existingDocId, newDocId);
  }

  await refreshSnapshot(new Set([newDocId]));
  if (!isRestoreContinuityValid()) {
    await closeOrphanedRestoredDocumentBestEffort(resp);
    return;
  }

  let applied = false;
  if (entry.kind === "lok" && resp.lok_session) {
    watermarkCoordinator.setVerifiedSpec(
      newDocId,
      resp.lok_session.watermark_spec,
    );
    const wmGate =
      await watermarkCoordinator.ensureMandatoryWatermarkReady(newDoc);
    if (!isRestoreContinuityValid()) {
      await closeOrphanedRestoredDocumentBestEffort(resp);
      return;
    }
    if (!wmGate.ok) {
      if (newDocId !== existingDocId) {
        try {
          await lokCloseDocument({
            document_session_id: newDocId,
            close_document_session: true,
          });
        } catch {
          // Best-effort cleanup of diverged worker before surfacing watermark error.
        }
      }
      setBanner(null, wmGate.reason);
      failInPlaceRestore(wmGate.reason);
      return;
    }
    applied = await entry.controller.openOpenedDocument(
      resp.lok_session,
      expectedSessionId,
      {
        closeDocumentSessionOnFailure: newDocId !== existingDocId,
        initialDirty: true,
      },
    );
    if (!isRestoreContinuityValid()) {
      if (applied || newDocId === existingDocId) {
        await closeOrphanedRestoredDocumentBestEffort(resp);
      }
      return;
    }
    if (!applied) {
      failInPlaceRestore(
        "Unable to load the restored draft into the editor. Please try again.",
      );
      return;
    }
  } else if (entry.kind === "wiki" && resp.editor_buffer) {
    if (!watermarkCoordinator.getSpec(newDocId)) {
      await watermarkCoordinator.syncWatermarkForDocument(newDoc, true);
      if (!isRestoreContinuityValid()) {
        await closeOrphanedRestoredDocumentBestEffort(resp);
        return;
      }
    }
    const wmGate =
      await watermarkCoordinator.ensureMandatoryWatermarkReady(newDoc);
    if (!isRestoreContinuityValid()) {
      await closeOrphanedRestoredDocumentBestEffort(resp);
      return;
    }
    if (!wmGate.ok) {
      setBanner(null, wmGate.reason);
      failInPlaceRestore(wmGate.reason);
      return;
    }
    const wmSpec = watermarkCoordinator.getSpec(newDocId);
    applied = entry.controller.applyRecoveredBuffer(resp.editor_buffer, {
      watermarkSpec: wmSpec,
      expectedSessionId,
    });
    if (!applied) {
      failInPlaceRestore(
        "Unable to load the restored draft into the editor. Please try again.",
      );
      return;
    }
    mountWikiWatermarkForDocument(newDocId, entry.controller);
  } else if (entry.kind === "editor" && resp.editor_buffer) {
    if (!watermarkCoordinator.getSpec(newDocId)) {
      await watermarkCoordinator.syncWatermarkForDocument(newDoc, true);
      if (!isRestoreContinuityValid()) {
        await closeOrphanedRestoredDocumentBestEffort(resp);
        return;
      }
    }
    const wmGate =
      await watermarkCoordinator.ensureMandatoryWatermarkReady(newDoc);
    if (!isRestoreContinuityValid()) {
      await closeOrphanedRestoredDocumentBestEffort(resp);
      return;
    }
    if (!wmGate.ok) {
      setBanner(null, wmGate.reason);
      failInPlaceRestore(wmGate.reason);
      return;
    }
    const wmSpec = watermarkCoordinator.getSpec(newDocId);
    applied = entry.controller.applyRecoveredBuffer(
      resp.editor_buffer,
      () => {
        if (openTabEntries.get(entry.docId) === entry) {
          renderEditorTabWrapper(entry);
        }
      },
      { watermarkSpec: wmSpec },
    );
    if (!applied) {
      failInPlaceRestore(
        "Unable to load the restored draft into the editor. Please try again.",
      );
      return;
    }
  } else {
    if (newDocId !== existingDocId && state.session?.status === "authenticated") {
      try {
        if (resp.editor_kind === "RichOffice") {
          await lokCloseDocument({
            document_session_id: newDocId,
            close_document_session: true,
          });
        } else {
          await editorIoCloseDocument({
            document_session_id: newDocId,
            close_document_session: true,
          });
        }
      } catch {
        // Best-effort cleanup of diverged session when editor payload is unsupported.
      }
    }
    failInPlaceRestore(
      "Unable to load the restored draft into this editor. Please try again.",
    );
    return;
  }

  if (!applied || !isRestoreContinuityValid()) {
    if (!isRestoreContinuityValid()) {
      await closeOrphanedRestoredDocumentBestEffort(resp);
    } else {
      failInPlaceRestore(
        "Unable to load the restored draft into the editor. Please try again.",
      );
    }
    return;
  }

  draftAutosave.markCleanAndClear(newDocId, { clearLocalDraftFlag: false });
  draftAutosave.setHasLocalDraft(newDocId, true);
  tabWorkspace.updateTabMeta(newDocId, {
    dirty: true,
    hasLocalDraft: true,
  });
  refreshTabHeaderAndStatus(newDocId);

  if (resp.live_version_changed) {
    tabRecoveryState.set(newDocId, {
      mode: "post_restore_conflict",
      draft: {
        draft_id: resp.draft_id,
        workspace_id: newDoc.workspace_id,
        resource_id: newDoc.resource_id,
        updated_at: resp.draft_saved_at,
        saved_at: resp.draft_saved_at,
        ciphertext_bytes: 0,
        kem_algorithm: "",
        metadata_locked: false,
      },
      liveVersionChanged: true,
      busy: false,
      error: null,
    });
    renderTabRecoveryBanner(newDocId);
  } else {
    clearTabRecoveryState(newDocId);
  }

  showToast(
    "Draft restored. Review your changes and click Save when ready.",
    "success",
  );
  void workspaceBrowser.refreshRecoverableDrafts();
}

async function executeRestoreTabDraft(docId: string): Promise<void> {
  const recovery = tabRecoveryState.get(docId);
  const entry = openTabEntries.get(docId);
  const sess = state.session;
  if (
    !recovery ||
    !entry ||
    entry.kind === "viewer" ||
    !sess ||
    sess.status !== "authenticated" ||
    !sess.session_id ||
    isDisplayProtectionBlocked() ||
    inFlightDraftRestores.has(docId) ||
    inFlightDraftDiscards.has(docId) ||
    inFlightConflictResolutions.has(docId)
  ) {
    return;
  }
  const targetEditor = resolveDraftEditorKindForEntry(entry);
  if (!targetEditor) {
    return;
  }
  const expectedSessionId = sess.session_id;
  const restoreTeardownGen = globalTeardownGeneration;
  const deviceId = workspaceBrowser.getActiveDeviceId();
  const tab = tabWorkspace.getTab(docId);
  const label = tab?.filename ?? recovery.draft.original_filename ?? "this document";

  inFlightDraftRestores.add(docId);
  recovery.busy = true;
  recovery.error = null;
  renderTabRecoveryBanner(docId);

  try {
    const resp = await runWithJitAuth(
      {
        actionContext: `restore your local draft for ‘${label}’`,
        requiresVault: true,
        deviceId,
      },
      () =>
        restoreDocumentDraft({
          workspace_id: recovery.draft.workspace_id,
          resource_id: recovery.draft.resource_id,
          document_session_id: docId,
          device_id: deviceId,
          expected_session_id: expectedSessionId,
          target_editor: targetEditor,
        }),
    );
    if (
      restoreTeardownGen !== globalTeardownGeneration ||
      isDisplayProtectionBlocked() ||
      state.session?.status !== "authenticated" ||
      state.session.session_id !== expectedSessionId ||
      !openTabEntries.has(docId)
    ) {
      await closeOrphanedRestoredDocumentBestEffort(resp);
      return;
    }
    await applyRestoredDraftInPlace(
      docId,
      entry,
      resp,
      restoreTeardownGen,
      expectedSessionId,
    );
  } catch (err) {
    if (restoreTeardownGen !== globalTeardownGeneration) {
      return;
    }
    const activeDocId = entry.docId;
    if (isJitAuthCancelledError(err)) {
      const current = tabRecoveryState.get(activeDocId);
      if (current) {
        current.busy = false;
        renderTabRecoveryBanner(activeDocId);
      }
      return;
    }
    if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
      clearTabRecoveryState(activeDocId);
      draftAutosave.cancelAll("session_ended");
      void refreshSnapshot();
      return;
    }
    if (isDraftAccessRevokedError(err)) {
      clearTabRecoveryState(activeDocId);
      draftAutosave.unregisterDocument(activeDocId);
      cleanupClosedTabLocally(activeDocId);
      showToast(formatIpcError(err), "error");
      void refreshSnapshot();
      void workspaceBrowser.refreshRecoverableDrafts();
      return;
    }
    const current = tabRecoveryState.get(activeDocId);
    if (current && openTabEntries.has(activeDocId)) {
      current.busy = false;
      current.error = formatIpcError(err);
      renderTabRecoveryBanner(activeDocId);
    }
  } finally {
    inFlightDraftRestores.delete(docId);
    inFlightDraftRestores.delete(entry.docId);
  }
}

async function handleDiscardTabDraft(docId: string): Promise<void> {
  const recovery = tabRecoveryState.get(docId);
  const sess = state.session;
  if (
    !recovery ||
    recovery.busy ||
    inFlightDraftRestores.has(docId) ||
    inFlightDraftDiscards.has(docId) ||
    inFlightConflictResolutions.has(docId) ||
    !sess ||
    sess.status !== "authenticated" ||
    !sess.session_id ||
    isDisplayProtectionBlocked()
  ) {
    return;
  }
  const expectedSessionId = sess.session_id;
  const discardTeardownGen = globalTeardownGeneration;
  const entryBeforeDiscard = openTabEntries.get(docId);
  const hadConflictBeforeDiscard = Boolean(
    entryBeforeDiscard &&
      entryBeforeDiscard.kind !== "viewer" &&
      entryBeforeDiscard.controller.hasConflict(),
  );
  inFlightDraftDiscards.add(docId);
  draftAutosave.markCleanAndClear(docId, { clearLocalDraftFlag: false });
  if (hadConflictBeforeDiscard) {
    draftAutosave.setConflictPaused(docId, true);
  }
  recovery.busy = true;
  recovery.error = null;
  renderTabRecoveryBanner(docId);
  try {
    await discardDocumentDraft({
      workspace_id: recovery.draft.workspace_id,
      resource_id: recovery.draft.resource_id,
      device_id: workspaceBrowser.getActiveDeviceId(),
      expected_session_id: expectedSessionId,
    });
    if (
      discardTeardownGen !== globalTeardownGeneration ||
      isDisplayProtectionBlocked() ||
      state.session?.status !== "authenticated" ||
      state.session.session_id !== expectedSessionId
    ) {
      return;
    }
    clearTabRecoveryState(docId);
    draftAutosave.markCleanAndClear(docId, { clearLocalDraftFlag: true });
    tabWorkspace.updateTabMeta(docId, { hasLocalDraft: false });
    const entry = openTabEntries.get(docId);
    const hasActiveConflict = Boolean(
      entry && entry.kind !== "viewer" && entry.controller.hasConflict(),
    );
    const stillDirty =
      entry && entry.kind !== "viewer"
        ? entry.kind === "editor"
          ? entry.controller.isDirty()
          : entry.controller.isDocumentDirty()
        : false;
    if (hasActiveConflict) {
      draftAutosave.setConflictPaused(docId, true);
    } else if (stillDirty) {
      draftAutosave.notifyContentEdited(docId);
    }
    showToast("Local draft discarded.", "info");
    void workspaceBrowser.refreshRecoverableDrafts();
  } catch (err) {
    if (discardTeardownGen !== globalTeardownGeneration) {
      return;
    }
    if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
      clearTabRecoveryState(docId);
      draftAutosave.cancelAll("session_ended");
      void refreshSnapshot();
      return;
    }
    const current = tabRecoveryState.get(docId);
    if (current && openTabEntries.has(docId)) {
      current.busy = false;
      current.error = formatIpcError(err);
      renderTabRecoveryBanner(docId);
    }
  } finally {
    inFlightDraftDiscards.delete(docId);
  }
}

type EditableOpenDocumentTabEntry = Exclude<
  OpenDocumentTabEntry,
  { kind: "viewer" }
>;

function setTabConflictActionBusy(
  entry: EditableOpenDocumentTabEntry,
  busy: boolean,
): void {
  if (entry.kind === "editor") {
    entry.controller.setConflictActionBusy(busy, () => {
      if (openTabEntries.get(entry.docId) === entry) {
        renderEditorTabWrapper(entry);
      }
    });
  } else if (entry.kind === "wiki") {
    entry.controller.setConflictActionBusy(busy);
  } else if (entry.kind === "lok") {
    entry.controller.setConflictActionBusy(busy);
  }
}

function setTabConflictError(
  entry: EditableOpenDocumentTabEntry,
  message: string | null,
  requiresKeyRefresh = false,
): void {
  if (entry.kind === "editor") {
    entry.controller.setConflictError(message, requiresKeyRefresh, () => {
      if (openTabEntries.get(entry.docId) === entry) {
        renderEditorTabWrapper(entry);
      }
    });
  } else if (entry.kind === "wiki") {
    entry.controller.setConflictError(message, requiresKeyRefresh);
  } else if (entry.kind === "lok") {
    entry.controller.setConflictError(message, requiresKeyRefresh);
  }
}

function setTabConflictState(
  entry: EditableOpenDocumentTabEntry,
  message: string,
): void {
  if (entry.kind === "editor") {
    entry.controller.setConflictState(message, () => {
      if (openTabEntries.get(entry.docId) === entry) {
        renderEditorTabWrapper(entry);
      }
    });
  } else if (entry.kind === "wiki") {
    entry.controller.setConflictState(message);
  } else if (entry.kind === "lok") {
    entry.controller.setConflictState(message);
  }
}

function clearTabConflict(
  entry: EditableOpenDocumentTabEntry,
  notice?: string | null,
): void {
  if (entry.kind === "editor") {
    entry.controller.clearConflict(notice, () => {
      if (openTabEntries.get(entry.docId) === entry) {
        renderEditorTabWrapper(entry);
      }
    });
  } else if (entry.kind === "wiki") {
    entry.controller.clearConflict(notice);
  } else if (entry.kind === "lok") {
    entry.controller.clearConflict(notice);
  }
}

function handleConflictActionSessionTeardown(err: unknown): void {
  const revoked = isDpopDeviceRevokedError(err);
  const reason = revoked ? "dpop_device_revoked" : "session_ended";
  overwriteConflictModal.close(reason, false);
  editLeaseModal.close(reason, false);
  draftAutosave.cancelAll(reason);
  if (revoked) {
    setBanner(null, DPOP_DEVICE_REVOKED_ERROR_MESSAGE);
    showToast(DPOP_DEVICE_REVOKED_ERROR_MESSAGE, "error");
  }
  void refreshSnapshot();
}

function handleConflictStateChanged(docId: string, inConflict: boolean): void {
  draftAutosave.setConflictPaused(docId, inConflict);
}

async function handleConflictSaveAsCopy(docId: string): Promise<void> {
  const entry = openTabEntries.get(docId);
  const sess = state.session;
  if (
    !entry ||
    entry.kind === "viewer" ||
    !sess ||
    sess.status !== "authenticated" ||
    !sess.session_id ||
    inFlightDraftRestores.has(docId) ||
    inFlightDraftDiscards.has(docId) ||
    inFlightConflictResolutions.has(docId) ||
    isDisplayProtectionBlocked()
  ) {
    return;
  }

  const expectedSessionId = sess.session_id;
  const actionTeardownGen = globalTeardownGeneration;
  const deviceId = workspaceBrowser.getActiveDeviceId();
  const tab = tabWorkspace.getTab(docId);
  const label = tab?.filename ?? "this document";
  const isContinuityValid = (): boolean =>
    actionTeardownGen === globalTeardownGeneration &&
    !isDisplayProtectionBlocked() &&
    state.session?.status === "authenticated" &&
    state.session.session_id === expectedSessionId &&
    openTabEntries.get(entry.docId) === entry;

  inFlightConflictResolutions.add(docId);
  let releasedInFlight = false;
  setTabConflictError(entry, null, false);
  setTabConflictActionBusy(entry, true);

  try {
    if (entry.kind === "wiki") {
      await entry.controller.flushPendingEdit();
      if (!isContinuityValid()) {
        return;
      }
    }
    const copy = await runWithJitAuth(
      {
        actionContext: `save a copy of ‘${label}’`,
        requiresVault: true,
        requiresStepUp: true,
        deviceId,
      },
      () =>
        saveDocumentAsCopy({
          document_session_id: docId,
          expected_session_id: expectedSessionId,
          device_id: deviceId,
          ...(entry.kind === "wiki" &&
          shouldAttachMarkdownContent(
            entry.kind,
            entry.controller.getActiveBufferFormat(),
          )
            ? { markdown_content: entry.controller.getDraftText() }
            : {}),
        }),
    );
    if (!isContinuityValid()) {
      return;
    }

    clearTabConflict(entry, `Saved copy as ‘${copy.filename}’.`);
    draftAutosave.setConflictPaused(docId, false);
    // Release the in-flight guard immediately once the conflict is resolved (`M-7`)
    // so Save/Conflict buttons and `inFlightConflictResolutions` stay in sync while
    // refreshing the workspace tree and opening the copy.
    inFlightConflictResolutions.delete(docId);
    setTabConflictActionBusy(entry, false);
    releasedInFlight = true;
    showToast(`Saved copy as ‘${copy.filename}’`, "success");
    try {
      await workspaceBrowser.refreshWorkspaceTreeAfterKeyRefresh(
        copy.workspace_id,
      );
      if (
        actionTeardownGen !== globalTeardownGeneration ||
        isDisplayProtectionBlocked() ||
        state.session?.status !== "authenticated" ||
        state.session.session_id !== expectedSessionId
      ) {
        return;
      }
      const opened = await handleOpenDocument(
        copy.workspace_id,
        copy.resource_id,
        deviceId,
        undefined,
        {
          effectivePermission: "edit",
          filename: copy.filename,
        },
      );
      if (
        !opened &&
        actionTeardownGen === globalTeardownGeneration &&
        !isDisplayProtectionBlocked()
      ) {
        showToast(
          `Saved copy as ‘${copy.filename}’, but unable to open it automatically.`,
          "warning",
        );
      }
    } catch (postCopyErr) {
      if (actionTeardownGen !== globalTeardownGeneration) {
        return;
      }
      if (
        isSessionEndedError(postCopyErr) ||
        isDpopDeviceRevokedError(postCopyErr)
      ) {
        handleConflictActionSessionTeardown(postCopyErr);
        return;
      }
      if (!isJitAuthCancelledError(postCopyErr)) {
        showToast(
          `Saved copy as ‘${copy.filename}’, but unable to open it automatically: ${formatIpcError(postCopyErr)}`,
          "warning",
        );
      }
    }
  } catch (err) {
    if (actionTeardownGen !== globalTeardownGeneration) {
      return;
    }
    if (isJitAuthCancelledError(err)) {
      return;
    }
    if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
      handleConflictActionSessionTeardown(err);
      return;
    }
    if (!isContinuityValid()) {
      return;
    }
    if (isWorkspaceKeysStaleError(err)) {
      const wsId = resolveWorkspaceIdForDocumentSession(docId);
      setTabConflictError(entry, WORKSPACE_KEYS_STALE_ERROR_MESSAGE, true);
      if (wsId) {
        setWorkspaceKeysStaleBanner(wsId, canRotateWorkspaceKeysById(wsId));
        render();
      }
      return;
    }
    setTabConflictError(entry, formatIpcError(err), false);
  } finally {
    if (!releasedInFlight) {
      inFlightConflictResolutions.delete(docId);
      if (openTabEntries.get(entry.docId) === entry) {
        setTabConflictActionBusy(entry, false);
      }
    }
  }
}

async function handleConflictReloadLatest(docId: string): Promise<void> {
  const entry = openTabEntries.get(docId);
  const sess = state.session;
  if (
    !entry ||
    entry.kind === "viewer" ||
    !sess ||
    sess.status !== "authenticated" ||
    !sess.session_id ||
    inFlightDraftRestores.has(docId) ||
    inFlightDraftDiscards.has(docId) ||
    inFlightConflictResolutions.has(docId) ||
    isDisplayProtectionBlocked()
  ) {
    return;
  }

  const expectedSessionId = sess.session_id;
  const actionTeardownGen = globalTeardownGeneration;
  const deviceId = workspaceBrowser.getActiveDeviceId();
  const tab = tabWorkspace.getTab(docId);
  const label = tab?.filename ?? "this document";
  const isContinuityValid = (): boolean =>
    actionTeardownGen === globalTeardownGeneration &&
    !isDisplayProtectionBlocked() &&
    state.session?.status === "authenticated" &&
    state.session.session_id === expectedSessionId &&
    openTabEntries.get(entry.docId) === entry;

  inFlightConflictResolutions.add(docId);
  let releasedInFlight = false;
  setTabConflictError(entry, null, false);
  setTabConflictActionBusy(entry, true);

  try {
    const resp = await runWithJitAuth(
      {
        actionContext: `reload the latest version of ‘${label}’`,
        requiresVault: true,
        deviceId,
      },
      () =>
        reloadDocumentSession({
          document_session_id: docId,
          expected_session_id: expectedSessionId,
          device_id: deviceId,
        }),
    );
    if (!isContinuityValid()) {
      return;
    }

    const reloadedDoc = resp.document;
    const reloadedDocId = reloadedDoc.document_session_id;
    const verifiedWmSpec =
      resp.lok_session?.watermark_spec ?? resp.watermark_spec;
    if (verifiedWmSpec) {
      watermarkCoordinator.setVerifiedSpec(reloadedDocId, verifiedWmSpec);
    } else if (!watermarkCoordinator.getSpec(reloadedDocId)) {
      await watermarkCoordinator.syncWatermarkForDocument(reloadedDoc, true);
      if (!isContinuityValid()) {
        return;
      }
    }
    const wmGate =
      await watermarkCoordinator.ensureMandatoryWatermarkReady(reloadedDoc);
    if (!isContinuityValid()) {
      return;
    }
    if (!wmGate.ok) {
      // H-3: Rust reload already committed and may have deleted `.vdraft`; reconcile
      // draft state and fail-close/scrub the active editor surface immediately.
      if (resp.draft_deleted) {
        draftAutosave.markCleanAndClear(reloadedDocId, {
          clearLocalDraftFlag: true,
        });
        clearTabRecoveryState(reloadedDocId);
        tabWorkspace.updateTabMeta(reloadedDocId, {
          dirty: false,
          hasLocalDraft: false,
        });
        void workspaceBrowser.refreshRecoverableDrafts();
      }
      if (entry.kind === "editor") {
        entry.controller.lockViewportFailClosed(reloadedDocId, wmGate.reason);
        renderEditorTabWrapper(entry);
      } else if (entry.kind === "wiki") {
        entry.controller.lockFailClosed(reloadedDocId, wmGate.reason);
      } else if (entry.kind === "lok") {
        entry.controller.lockViewportFailClosed(reloadedDocId, wmGate.reason);
      }
      setBanner(null, wmGate.reason);
      render();
      return;
    }
    const wmSpec = watermarkCoordinator.getSpec(reloadedDocId);

    const reloadPlan = classifyReloadSessionResponse(entry.kind, resp);
    let applied = false;
    if (
      reloadPlan.kind === "apply_lok" &&
      entry.kind === "lok" &&
      resp.lok_session
    ) {
      applied = await entry.controller.applyReloadedDocument(
        resp.lok_session,
        expectedSessionId,
      );
    } else if (
      reloadPlan.kind === "apply_buffer" &&
      entry.kind === "wiki" &&
      resp.editor_buffer
    ) {
      applied = entry.controller.applyReloadedBuffer(resp.editor_buffer, {
        watermarkSpec: wmSpec,
        expectedSessionId,
      });
      if (applied) {
        mountWikiWatermarkForDocument(reloadedDocId, entry.controller);
      }
    } else if (
      reloadPlan.kind === "apply_buffer" &&
      entry.kind === "editor" &&
      resp.editor_buffer
    ) {
      applied = entry.controller.applyReloadedBuffer(
        resp.editor_buffer,
        () => {
          if (openTabEntries.get(entry.docId) === entry) {
            renderEditorTabWrapper(entry);
          }
        },
        { watermarkSpec: wmSpec },
      );
    } else {
      if (resp.draft_deleted) {
        draftAutosave.setHasLocalDraft(reloadedDocId, false);
        clearTabRecoveryState(reloadedDocId);
        tabWorkspace.updateTabMeta(reloadedDocId, { hasLocalDraft: false });
        void workspaceBrowser.refreshRecoverableDrafts();
      }
      const formatChangeMsg =
        "This document's format changed elsewhere. Close and reopen it from the workspace to view the latest version.";
      setTabConflictError(entry, formatChangeMsg, false);
      showToast(formatChangeMsg, "warning");
      return;
    }

    if (!isContinuityValid()) {
      return;
    }
    if (!applied) {
      if (entry.kind === "lok" && entry.controller.isSessionMountFailed()) {
        // H-4: Rust reload already committed the remote bytes and deleted `.vdraft`;
        // reconcile clean/draft state while keeping the reload-only recovery bar active.
        registerAutosaveForTab(reloadedDoc, entry, false, resp.editor_kind);
        draftAutosave.markCleanAndClear(reloadedDocId, {
          clearLocalDraftFlag: true,
        });
        draftAutosave.setConflictPaused(reloadedDocId, true);
        clearTabRecoveryState(reloadedDocId);
        tabWorkspace.updateTabMeta(reloadedDocId, {
          dirty: false,
          hasLocalDraft: false,
          filename: reloadedDoc.original_filename,
          virtualPath: reloadedDoc.virtual_path,
          mimeHint: reloadedDoc.mime_hint,
          iconKind: deriveTabIconKind(
            reloadedDoc.original_filename,
            reloadedDoc.mime_hint,
          ),
        });
        refreshTabHeaderAndStatus(reloadedDocId);
        void workspaceBrowser.refreshRecoverableDrafts();
        showToast(RELOAD_MOUNT_FAILED_RECOVERY_MESSAGE, "warning");
        return;
      }
      if (entry.controller.hasConflict()) {
        const reloadErrMsg =
          "Unable to load the latest saved version into the editor. Please try again.";
        setTabConflictError(entry, reloadErrMsg, false);
        showToast(reloadErrMsg, "error");
      } else {
        showToast(
          "Unable to verify document protection while loading the latest version. Close and reopen the document from the workspace.",
          "error",
        );
      }
      return;
    }

    registerAutosaveForTab(reloadedDoc, entry, false, resp.editor_kind);
    draftAutosave.markCleanAndClear(reloadedDocId, {
      clearLocalDraftFlag: true,
    });
    clearTabRecoveryState(reloadedDocId);
    tabWorkspace.updateTabMeta(reloadedDocId, {
      dirty: false,
      hasLocalDraft: false,
      filename: reloadedDoc.original_filename,
      virtualPath: reloadedDoc.virtual_path,
      mimeHint: reloadedDoc.mime_hint,
      iconKind: deriveTabIconKind(
        reloadedDoc.original_filename,
        reloadedDoc.mime_hint,
      ),
    });
    refreshTabHeaderAndStatus(reloadedDocId);
    // Release the in-flight guard immediately once local state is reconciled (`M-7`)
    // before awaiting `refreshSnapshot`.
    inFlightConflictResolutions.delete(docId);
    setTabConflictActionBusy(entry, false);
    releasedInFlight = true;
    void workspaceBrowser.refreshRecoverableDrafts();
    void workspaceBrowser.refreshEditLeases();
    showToast("Reloaded latest saved version", "success");
    await refreshSnapshot(new Set([reloadedDocId]));
  } catch (err) {
    if (actionTeardownGen !== globalTeardownGeneration) {
      return;
    }
    if (isJitAuthCancelledError(err)) {
      return;
    }
    if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
      handleConflictActionSessionTeardown(err);
      return;
    }
    if (!isContinuityValid()) {
      return;
    }
    if (isDraftAccessRevokedError(err)) {
      clearTabRecoveryState(docId);
      draftAutosave.setHasLocalDraft(docId, false);
      tabWorkspace.updateTabMeta(docId, { hasLocalDraft: false });
      void workspaceBrowser.refreshRecoverableDrafts();
    }
    setTabConflictError(entry, formatIpcError(err), false);
    // H-3: Trigger snapshot refresh so any post-commit Rust abort or confirmed access
    // revocation deterministically cleans up a closed tab via `cleanupClosedTabLocally`.
    void refreshSnapshot();
  } finally {
    if (!releasedInFlight) {
      inFlightConflictResolutions.delete(docId);
      if (openTabEntries.get(entry.docId) === entry) {
        setTabConflictActionBusy(entry, false);
      }
    }
  }
}

function handleConflictRequestOverwrite(docId: string): void {
  const entry = openTabEntries.get(docId);
  if (
    !entry ||
    entry.kind === "viewer" ||
    inFlightDraftRestores.has(docId) ||
    inFlightDraftDiscards.has(docId) ||
    inFlightConflictResolutions.has(docId) ||
    entry.controller.isBusy() ||
    !isWorkspaceUnlocked() ||
    isDisplayProtectionBlocked()
  ) {
    return;
  }
  devicesSettingsPanel.teardown("overwrite_conflict_modal", {
    preserveAffectedWorkspaces: true,
  });
  state.settingsModalOpen = false;
  contextualModal.close();
  shareModal.close("overwrite_conflict_modal");
  moveModal.close("overwrite_conflict_modal");
  keyRefreshModal.close("overwrite_conflict_modal");
  draftConflictModal.close(false);
  editLeaseModal.close("overwrite_conflict_modal", false);

  const tab = tabWorkspace.getTab(docId);
  const workspaceId = resolveWorkspaceIdForDocumentSession(docId) ?? "";
  overwriteConflictModal.open({
    documentSessionId: docId,
    workspaceId,
    filename: tab?.filename ?? "this document",
    canRefreshWorkspaceKeys: () =>
      canRotateWorkspaceKeysById(
        workspaceId || resolveWorkspaceIdForDocumentSession(docId),
      ),
    onRefreshWorkspaceKeys: () => {
      const wsId = workspaceId || resolveWorkspaceIdForDocumentSession(docId);
      overwriteConflictModal.close("key_refresh_modal", false);
      if (wsId) {
        openWorkspaceKeyRefreshModalById(wsId);
      }
    },
    onConfirm: (modalGen) => {
      void executeForceOverwrite(docId, modalGen);
    },
    onCancel: () => {},
  });
}

async function executeForceOverwrite(
  docId: string,
  modalGen: number,
): Promise<void> {
  const entry = openTabEntries.get(docId);
  const sess = state.session;
  if (
    !entry ||
    entry.kind === "viewer" ||
    !sess ||
    sess.status !== "authenticated" ||
    !sess.session_id ||
    inFlightDraftRestores.has(docId) ||
    inFlightDraftDiscards.has(docId) ||
    inFlightConflictResolutions.has(docId) ||
    isDisplayProtectionBlocked()
  ) {
    return;
  }

  const expectedSessionId = sess.session_id;
  const actionTeardownGen = globalTeardownGeneration;
  const deviceId = workspaceBrowser.getActiveDeviceId();
  const tab = tabWorkspace.getTab(docId);
  const label = tab?.filename ?? "this document";
  const isContinuityValid = (): boolean =>
    actionTeardownGen === globalTeardownGeneration &&
    !isDisplayProtectionBlocked() &&
    state.session?.status === "authenticated" &&
    state.session.session_id === expectedSessionId &&
    openTabEntries.get(entry.docId) === entry;

  inFlightConflictResolutions.add(docId);
  overwriteConflictModal.setError(null, false, modalGen);
  overwriteConflictModal.setBusy(true, modalGen);
  setTabConflictError(entry, null, false);
  setTabConflictActionBusy(entry, true);

  let jitTracked = false;
  try {
    if (entry.kind === "wiki") {
      await entry.controller.flushPendingEdit();
      if (!isContinuityValid()) {
        return;
      }
    }
    jitTracked = overwriteConflictModal.beginJitRequest(modalGen);
    if (!jitTracked) {
      return;
    }
    let resp: ForceOverwriteDocumentSessionResponseDto;
    try {
      resp = await runWithJitAuth(
        {
          actionContext: `overwrite ‘${label}’`,
          requiresVault: true,
          requiresStepUp: true,
          deviceId,
        },
        () =>
          forceOverwriteDocumentSession({
            document_session_id: docId,
            confirm_overwrite: true,
            expected_session_id: expectedSessionId,
            device_id: deviceId,
            ...(entry.kind === "wiki" &&
            shouldAttachMarkdownContent(
              entry.kind,
              entry.controller.getActiveBufferFormat(),
            )
              ? { markdown_content: entry.controller.getDraftText() }
              : {}),
          }),
      );
    } finally {
      if (jitTracked) {
        overwriteConflictModal.endJitRequest(modalGen);
        jitTracked = false;
      }
    }
    if (!isContinuityValid()) {
      return;
    }

    overwriteConflictModal.close("overwrite_completed", true);
    if (entry.kind === "editor") {
      entry.controller.applyOverwriteSuccess(resp, () => {
        if (openTabEntries.get(entry.docId) === entry) {
          renderEditorTabWrapper(entry);
        }
      });
    } else if (entry.kind === "wiki") {
      entry.controller.applyOverwriteSuccess(resp);
    } else if (entry.kind === "lok") {
      entry.controller.applyOverwriteSuccess(resp);
    }
    handleDocumentFullSaveCompleted(docId);
    refreshTabHeaderAndStatus(docId);
    showToast(
      resp.rotated
        ? "Overwrote document & rotated key"
        : "Overwrote document",
      "success",
    );
    void refreshSnapshot();
  } catch (err) {
    if (actionTeardownGen !== globalTeardownGeneration) {
      return;
    }
    if (isJitAuthCancelledError(err)) {
      return;
    }
    if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
      handleConflictActionSessionTeardown(err);
      return;
    }
    if (!isContinuityValid()) {
      return;
    }
    if (isStorageConflictError(err)) {
      overwriteConflictModal.close("storage_conflict_raced", true);
      setTabConflictState(entry, OVERWRITE_CONFLICT_RACED_MESSAGE);
      draftAutosave.setConflictPaused(docId, true);
      showToast(
        "Another newer version was saved. Choose how to resolve this conflict.",
        "warning",
      );
      return;
    }
    if (isWorkspaceKeysStaleError(err)) {
      const wsId = resolveWorkspaceIdForDocumentSession(docId);
      overwriteConflictModal.setError(
        WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
        true,
        modalGen,
      );
      setTabConflictError(entry, WORKSPACE_KEYS_STALE_ERROR_MESSAGE, true);
      if (wsId) {
        setWorkspaceKeysStaleBanner(wsId, canRotateWorkspaceKeysById(wsId));
        render();
      }
      return;
    }
    overwriteConflictModal.setError(formatIpcError(err), false, modalGen);
  } finally {
    if (jitTracked) {
      overwriteConflictModal.endJitRequest(modalGen);
      jitTracked = false;
    }
    inFlightConflictResolutions.delete(docId);
    overwriteConflictModal.setBusy(false, modalGen);
    if (openTabEntries.get(entry.docId) === entry) {
      setTabConflictActionBusy(entry, false);
    }
  }
}

function resolveEditLeaseHolderLabel(
  lease: Pick<DocumentEditLeaseDto, "holder_user_id" | "is_self">,
): string {
  return formatEditLeaseHolderLabel(lease, {
    currentUserId: state.session?.user_id,
    currentUsername: state.session?.username,
  });
}

function resolveEditLeasePresenceForOpenedDoc(
  doc: OpenDocumentSessionDto,
  options?: {
    leasePosture?: "read_only" | "edit_anyway" | "acquire_direct";
    editLeaseHolderLabel?: string;
  },
): TabEditLeasePresence | null {
  if (options?.leasePosture === "read_only" && options.editLeaseHolderLabel) {
    return {
      holderLabel: options.editLeaseHolderLabel,
      mode: "read_only",
    };
  }
  if (options?.leasePosture === "edit_anyway" && options.editLeaseHolderLabel) {
    return {
      holderLabel: options.editLeaseHolderLabel,
      mode: "edit_anyway",
    };
  }
  if (doc.edit_lease && !doc.edit_lease.acquired && !doc.edit_lease.is_self) {
    return {
      holderLabel: resolveEditLeaseHolderLabel(doc.edit_lease),
      mode: "edit_anyway",
    };
  }
  return null;
}

async function executeForceReleaseEditLease(
  workspaceId: string,
  resourceId: string,
  deviceId: string | undefined,
  passphrase: string | undefined,
  hint: {
    effectivePermission: EffectivePermission;
    filename: string;
    virtualPath?: string;
    openToSide?: boolean;
  },
  modalGen: number,
): Promise<void> {
  const sess = state.session;
  if (
    !sess ||
    sess.status !== "authenticated" ||
    !sess.session_id ||
    isDisplayProtectionBlocked() ||
    !editLeaseModal.isOpen() ||
    editLeaseModal.getGeneration() !== modalGen
  ) {
    return;
  }

  const expectedSessionId = sess.session_id;
  const actionTeardownGen = globalTeardownGeneration;
  const actionWorkspaceSwitchGen = workspaceSwitchGeneration;
  const label = hint.filename.trim() || "this document";
  const isContinuityValid = (): boolean => {
    const activeWorkspaceId = workspaceBrowser.getActiveWorkspaceId();
    return (
      actionTeardownGen === globalTeardownGeneration &&
      actionWorkspaceSwitchGen === workspaceSwitchGeneration &&
      (activeWorkspaceId === null || activeWorkspaceId === workspaceId) &&
      !isDisplayProtectionBlocked() &&
      state.session?.status === "authenticated" &&
      state.session.session_id === expectedSessionId &&
      editLeaseModal.isOpen() &&
      editLeaseModal.getGeneration() === modalGen
    );
  };

  editLeaseModal.setError(null, modalGen);
  editLeaseModal.setBusy(true, modalGen);

  let jitTracked = false;
  try {
    jitTracked = editLeaseModal.beginJitRequest(modalGen);
    if (!jitTracked) {
      return;
    }
    try {
      await runWithJitAuth(
        {
          actionContext: `release the edit lock on ‘${label}’`,
          requiresVault: true,
          requiresStepUp: true,
          deviceId,
        },
        () =>
          releaseDocumentEditLease({
            workspace_id: workspaceId,
            resource_id: resourceId,
            force: true,
            expected_session_id: expectedSessionId,
          }),
      );
    } finally {
      if (jitTracked) {
        editLeaseModal.endJitRequest(modalGen);
        jitTracked = false;
      }
    }
    if (!isContinuityValid()) {
      return;
    }

    editLeaseModal.close("force_released", true);
    void workspaceBrowser.refreshEditLeases();
    showToast("Edit lock released", "success");
    void handleOpenDocument(workspaceId, resourceId, deviceId, passphrase, {
      ...hint,
      leasePosture: "acquire_direct",
    });
  } catch (err) {
    if (
      actionTeardownGen !== globalTeardownGeneration ||
      actionWorkspaceSwitchGen !== workspaceSwitchGeneration
    ) {
      return;
    }
    if (isJitAuthCancelledError(err)) {
      return;
    }
    if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
      handleConflictActionSessionTeardown(err);
      return;
    }
    if (!isContinuityValid()) {
      return;
    }
    if (isWorkspaceIntegrityError(err) || isIdentityVerificationError(err)) {
      state.verificationAlertCode = parseIpcError(err)?.code ?? null;
      editLeaseModal.setError(formatIpcError(err), modalGen);
      return;
    }
    if (isForbiddenError(err)) {
      editLeaseModal.setError(
        "Only workspace owners and admins can release another person's edit lock.",
        modalGen,
      );
      return;
    }
    editLeaseModal.setError(formatIpcError(err), modalGen);
  } finally {
    if (jitTracked) {
      editLeaseModal.endJitRequest(modalGen);
      jitTracked = false;
    }
    editLeaseModal.setBusy(false, modalGen);
  }
}

function openEditLeaseConflictModal(
  workspaceId: string,
  resourceId: string,
  deviceId: string | undefined,
  passphrase: string | undefined,
  lease: DocumentEditLeaseDto,
  hint: {
    effectivePermission: EffectivePermission;
    filename: string;
    virtualPath?: string;
    openToSide?: boolean;
  },
): void {
  if (!isWorkspaceUnlocked() || isDisplayProtectionBlocked()) {
    return;
  }
  devicesSettingsPanel.teardown("edit_lease_modal", {
    preserveAffectedWorkspaces: true,
  });
  state.settingsModalOpen = false;
  contextualModal.close();
  shareModal.close("edit_lease_modal");
  moveModal.close("edit_lease_modal");
  keyRefreshModal.close("edit_lease_modal");
  draftConflictModal.close(false);
  overwriteConflictModal.close("edit_lease_modal", false);

  const activeTree = workspaceBrowser.getActiveTree();
  const virtualPath =
    hint.virtualPath ??
    activeTree?.entries.find((e) => e.resource_id === resourceId)?.virtual_path;
  const holderLabel = resolveEditLeaseHolderLabel(lease);
  const canForceRelease = canRotateWorkspaceKeysById(workspaceId);

  editLeaseModal.open({
    workspaceId,
    resourceId,
    virtualPath,
    filename: hint.filename,
    lease,
    holderLabel,
    canForceRelease,
    onOpenReadOnly: () => {
      editLeaseModal.close("open_read_only", true);
      void handleOpenDocument(workspaceId, resourceId, deviceId, passphrase, {
        ...hint,
        virtualPath,
        leasePosture: "read_only",
        editLeaseHolderLabel: holderLabel,
      });
    },
    onEditAnyway: () => {
      editLeaseModal.close("edit_anyway", true);
      void handleOpenDocument(workspaceId, resourceId, deviceId, passphrase, {
        ...hint,
        virtualPath,
        leasePosture: "edit_anyway",
        editLeaseHolderLabel: holderLabel,
      });
    },
    onConfirmForceRelease: (modalGen) => {
      void executeForceReleaseEditLease(
        workspaceId,
        resourceId,
        deviceId,
        passphrase,
        { ...hint, virtualPath },
        modalGen,
      );
    },
    onCancel: () => {},
  });
}

async function handleRecoverDraftFromHub(
  draft: RecoverableDraftSummaryDto,
): Promise<boolean> {
  if (isDisplayProtectionBlocked()) {
    setBanner(null, getDisplayProtectionBlockedMessage());
    return false;
  }
  const existingTab = tabWorkspace.findTabByResource(
    draft.workspace_id,
    draft.resource_id,
  );
  if (existingTab) {
    tabWorkspace.activateTab(existingTab.tabId);
    const existingEntry = openTabEntries.get(existingTab.tabId);
    if (
      !tabRecoveryState.has(existingTab.tabId) &&
      existingEntry &&
      existingEntry.kind !== "viewer" &&
      existingTab.accessMode === "editable"
    ) {
      const liveDoc = state.session?.open_document_sessions.find(
        (d) => d.document_session_id === existingTab.tabId,
      );
      const liveVersionChanged = liveDoc
        ? detectDraftLiveVersionConflict(draft, liveDoc)
        : false;
      tabRecoveryState.set(existingTab.tabId, {
        mode: "available",
        draft,
        liveVersionChanged,
        busy: false,
        error: null,
      });
      draftAutosave.setHasLocalDraft(existingTab.tabId, true);
      tabWorkspace.updateTabMeta(existingTab.tabId, { hasLocalDraft: true });
      renderTabRecoveryBanner(existingTab.tabId);
    }
    if (tabRecoveryState.has(existingTab.tabId)) {
      handleRestoreTabDraftClick(existingTab.tabId);
    }
    return false;
  }
  const sess = state.session;
  if (!sess || sess.status !== "authenticated" || !sess.session_id) {
    return false;
  }
  const expectedSessionId = sess.session_id;
  const openTeardownGen = globalTeardownGeneration;
  const deviceId = workspaceBrowser.getActiveDeviceId();
  const label = draft.original_filename ?? "this document";
  const inFlightKey = `${draft.workspace_id}\0${draft.resource_id}`;
  const existingInFlight = inFlightDocumentOpens.get(inFlightKey);
  if (existingInFlight) {
    const ok = await existingInFlight;
    if (
      ok &&
      openTeardownGen === globalTeardownGeneration &&
      isWorkspaceUnlocked() &&
      !isDisplayProtectionBlocked()
    ) {
      const openedTab = tabWorkspace.findTabByResource(
        draft.workspace_id,
        draft.resource_id,
      );
      if (openedTab) {
        tabWorkspace.activateTab(openedTab.tabId);
      }
    }
    return false;
  }

  let recovered = false;
  const recoverPromise = (async (): Promise<boolean> => {
    await runAction(async () => {
      try {
        const resp = await runWithJitAuth(
          {
            actionContext: `recover your local draft for ‘${label}’`,
            requiresVault: true,
            deviceId,
          },
          () =>
            restoreDocumentDraft({
              workspace_id: draft.workspace_id,
              resource_id: draft.resource_id,
              device_id: deviceId,
              expected_session_id: expectedSessionId,
            }),
        );
        if (
          openTeardownGen !== globalTeardownGeneration ||
          isDisplayProtectionBlocked() ||
          state.session?.status !== "authenticated" ||
          state.session.session_id !== expectedSessionId
        ) {
          await closeOrphanedRestoredDocumentBestEffort(resp);
          return;
        }
        const doc = resp.document;
        const docId = doc.document_session_id;
        await refreshSnapshot(new Set([docId]));
        if (
          !isDocumentEligibleForTabRegistration(docId, openTeardownGen) ||
          state.session?.session_id !== expectedSessionId
        ) {
          await closeOrphanedRestoredDocumentBestEffort(resp);
          return;
        }

        if (resp.editor_kind === "RichOffice" && resp.lok_session) {
          watermarkCoordinator.setVerifiedSpec(
            docId,
            resp.lok_session.watermark_spec,
          );
          const wmGate =
            await watermarkCoordinator.ensureMandatoryWatermarkReady(doc);
          if (
            !wmGate.ok ||
            !isDocumentEligibleForTabRegistration(docId, openTeardownGen) ||
            state.session?.session_id !== expectedSessionId
          ) {
            await closeOrphanedLokOnFailure(docId, true);
            if (!wmGate.ok) {
              setBanner(null, wmGate.reason);
            }
            return;
          }
          const ctrl = createPerTabLokController(docId);
          const entry: Extract<OpenDocumentTabEntry, { kind: "lok" }> = {
            kind: "lok",
            docId,
            controller: ctrl,
            paneEl: ctrl.getElement(),
          };
          const reg = registerDocumentTab(doc, entry, {
            expectedTeardownGen: openTeardownGen,
            skipDraftProbe: true,
          });
          if (reg !== "created") {
            if (reg === "ineligible") {
              await closeOrphanedLokOnFailure(docId, true);
            }
            return;
          }
          const ok = await ctrl.openOpenedDocument(
            resp.lok_session,
            expectedSessionId,
            { closeDocumentSessionOnFailure: true, initialDirty: true },
          );
          if (!ok) {
            cleanupClosedTabLocally(docId);
            return;
          }
        } else if (resp.editor_kind === "MarkdownWiki" && resp.editor_buffer) {
          const wmGate =
            await watermarkCoordinator.ensureMandatoryWatermarkReady(doc);
          if (
            !wmGate.ok ||
            !isDocumentEligibleForTabRegistration(docId, openTeardownGen) ||
            state.session?.session_id !== expectedSessionId
          ) {
            await closeOrphanedDocumentSessionBestEffort(docId);
            if (!wmGate.ok) {
              setBanner(null, wmGate.reason);
            }
            return;
          }
          const ctrl = createPerTabWikiController(docId);
          const entry: Extract<OpenDocumentTabEntry, { kind: "wiki" }> = {
            kind: "wiki",
            docId,
            controller: ctrl,
            paneEl: ctrl.getElement(),
          };
          const reg = registerDocumentTab(doc, entry, {
            expectedTeardownGen: openTeardownGen,
            skipDraftProbe: true,
          });
          if (reg !== "created") {
            if (reg === "ineligible") {
              await closeOrphanedDocumentSessionBestEffort(docId);
            }
            return;
          }
          ctrl.openEditableBuffer(
            {
              document: doc,
              buffer: { ...resp.editor_buffer, dirty: true },
              watermark_spec: watermarkCoordinator.getSpec(docId),
            },
            workspaceBrowser.getActiveTree(),
            expectedSessionId,
          );
        } else if (resp.editor_buffer) {
          const tabEditor = new EditorViewportController(
            createPerTabEditorControllerOptions(),
          );
          const wrapperEl = el("div", "editor-tab-wrapper");
          const entry: Extract<OpenDocumentTabEntry, { kind: "editor" }> = {
            kind: "editor",
            docId,
            controller: tabEditor,
            wrapperEl,
            paneEl: wrapperEl,
          };
          const ok = await tabEditor.openRecoveredBuffer(
            {
              document: doc,
              buffer: { ...resp.editor_buffer, dirty: true },
              watermark_spec: watermarkCoordinator.getSpec(docId),
            },
            () => {
              if (
                openTabEntries.get(entry.docId) === entry &&
                isDocumentEligibleForTabRegistration(
                  entry.docId,
                  openTeardownGen,
                )
              ) {
                renderEditorTabWrapper(entry);
              }
            },
            {
              watermarkRequired: doc.watermark_required,
              onWatermarkSpecLoaded: (loadedSpec) => {
                watermarkCoordinator.setVerifiedSpec(
                  loadedSpec.document_session_id,
                  loadedSpec,
                );
              },
              onWatermarkError: (failedDocId, errMsg) => {
                watermarkCoordinator.setError(failedDocId, errMsg);
              },
              onWatermarkFailClosed: (lockedDocId, reason) => {
                recordRuntimeFailClosed(lockedDocId, reason);
              },
              onDirtyChanged: (dirtyDocId, dirty) => {
                recordUserActivity();
                tabWorkspace.updateTabMeta(dirtyDocId, { dirty });
              },
              onContentEdited: (editedDocId) => {
                recordUserActivity();
                draftAutosave.notifyContentEdited(editedDocId);
              },
            },
          );
          if (!ok) {
            tabEditor.wipeForPurge("open_recovered_failed");
            wrapperEl.replaceChildren();
            await closeOrphanedDocumentSessionBestEffort(docId);
            return;
          }
          const reg = registerDocumentTab(doc, entry, {
            expectedTeardownGen: openTeardownGen,
            skipDraftProbe: true,
          });
          if (reg !== "created") {
            tabEditor.wipeForPurge("register_ineligible");
            wrapperEl.replaceChildren();
            if (reg === "ineligible") {
              await closeOrphanedDocumentSessionBestEffort(docId);
            }
            return;
          }
          renderEditorTabWrapper(entry);
        } else {
          await closeOrphanedRestoredDocumentBestEffort(resp);
          showToast(
            "Unable to open the restored draft in this editor. Please try again.",
            "error",
          );
          return;
        }

        draftAutosave.setHasLocalDraft(docId, true);
        tabWorkspace.updateTabMeta(docId, { dirty: true, hasLocalDraft: true });
        refreshTabHeaderAndStatus(docId);

        if (resp.live_version_changed) {
          tabRecoveryState.set(docId, {
            mode: "post_restore_conflict",
            draft: {
              draft_id: resp.draft_id,
              workspace_id: doc.workspace_id,
              resource_id: doc.resource_id,
              updated_at: resp.draft_saved_at,
              saved_at: resp.draft_saved_at,
              ciphertext_bytes: 0,
              kem_algorithm: "",
              metadata_locked: false,
            },
            liveVersionChanged: true,
            busy: false,
            error: null,
          });
          renderTabRecoveryBanner(docId);
        }
        showToast(
          "Draft restored. Review your changes and click Save when ready.",
          "success",
        );
        void workspaceBrowser.refreshRecoverableDrafts();
        void workspaceBrowser.refreshEditLeases();
        recovered = true;
      } catch (err) {
        if (isJitAuthCancelledError(err)) {
          return;
        }
        if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
          draftAutosave.cancelAll("session_ended");
          void refreshSnapshot();
          return;
        }
        if (isDraftAccessRevokedError(err)) {
          showToast(formatIpcError(err), "error");
          void refreshSnapshot();
          void workspaceBrowser.refreshRecoverableDrafts();
          recovered = true;
          return;
        }
        showToast(formatIpcError(err), "error");
      }
    });
    return recovered;
  })();

  inFlightDocumentOpens.set(inFlightKey, recoverPromise);
  try {
    return await recoverPromise;
  } finally {
    if (inFlightDocumentOpens.get(inFlightKey) === recoverPromise) {
      inFlightDocumentOpens.delete(inFlightKey);
    }
  }
}

interface PersistentWorkspaceShellRefs {
  shellEl: HTMLElement;
  tabBarHostEl: HTMLElement;
  stageEl: HTMLElement;
  filesPaneEl: HTMLElement;
  docStageEl: HTMLElement;
  modalHostEl: HTMLElement;
  toastHostEl: HTMLElement;
}

let persistentWorkspaceShell: PersistentWorkspaceShellRefs | null = null;
let persistentDocStageEl: HTMLElement | null = null;
let lastFullscreenRequested = false;

function syncNativeFullscreenBestEffort(fullscreen: boolean): void {
  if (lastFullscreenRequested === fullscreen) {
    return;
  }
  lastFullscreenRequested = fullscreen;
  void setWindowFullscreen({ fullscreen }).catch(() => {
    // Graceful no-op outside Tauri or if native fullscreen is unavailable.
  });
}

function isTabPaneCurrentlyActive(docId: string): boolean {
  if (tabWorkspace.isFilesTabActive()) {
    return false;
  }
  return tabWorkspace.getFocusedPaneTabId() === docId;
}

const tabWorkspace = new TabWorkspaceManager({
  onStateChanged: () => {
    render();
  },
  onTabActivated: (tabId) => {
    if (tabId !== FILES_TAB_ID) {
      refreshTabHeaderAndStatus(tabId);
    }
  },
  onVisiblePanesChanged: (visibleTabIds) => {
    for (const tabId of visibleTabIds) {
      const wm = perTabWatermarks.get(tabId);
      wm?.controller.refresh();
      const entry = openTabEntries.get(tabId);
      if (entry?.kind === "editor") {
        entry.controller.refreshWatermark();
      }
      if (entry?.kind === "lok") {
        void entry.controller.renderVisibleTiles();
      }
    }
  },
  onSaveTab: async (tabId) => saveTabById(tabId),
  onCloseTabConfirmed: async (tabId) => {
    await executeCloseSingleDocumentTab(tabId);
  },
  onFocusModeChanged: (focusMode) => {
    syncNativeFullscreenBestEffort(focusMode);
  },
  onOpenSecuritySettings: () => {
    openSettingsModal("security");
  },
  onShareTab: (tab) => {
    void handleShareDocumentTab(tab);
  },
  onInDocSearch: (tabId, query, focusMatch) => {
    handleInDocSearch(tabId, query, focusMatch);
  },
  onZoomChange: (tabId, zoom) => {
    handleTabZoomChange(tabId, zoom);
  },
  onToast: showToast,
  onWindowCloseApproved: () => {
    void finalizeApprovedWindowClose();
  },
});

let windowCloseApproved = false;

async function finalizeApprovedWindowClose(): Promise<void> {
  windowCloseApproved = true;
  clearAuthSecretInputs();
  jitAuth.cancelActivePrompt("window_close");
  contextualModal.close();
  shareModal.close();
  moveModal.close();
  keyRefreshModal.close("window_close");
  overwriteConflictModal.close("window_close", false);
  editLeaseModal.close("window_close", false);
  devicesSettingsPanel.teardown("window_close");
  await purgeAllTabsAndExitFocusMode("window_close");
  try {
    await approveWindowClose();
  } catch {
    // Best-effort fallback outside native Tauri runtime.
  }
}

function hasAnyLokCanvasFocus(): boolean {
  if (lokController.hasCanvasFocus()) {
    return true;
  }
  for (const entry of openTabEntries.values()) {
    if (entry.kind === "lok" && entry.controller.hasCanvasFocus()) {
      return true;
    }
  }
  return false;
}

function createPerTabEditorControllerOptions() {
  return {
    printDlpCoordinator,
    onPrintBlocked: (blockedDocId: string | null) => {
      showToast("Printing is disabled for protected documents.", "warning");
      if (blockedDocId) {
        cleanupClosedTabLocally(blockedDocId);
        void closeDocumentSession({
          document_session_id: blockedDocId,
        }).catch(() => {});
        void refreshSnapshot();
      }
    },
  };
}

function refreshTabHeaderAndStatus(docId: string): void {
  const entry = openTabEntries.get(docId);
  if (!entry) {
    return;
  }
  if (entry.kind === "lok") {
    tabWorkspace.updateTabMeta(docId, {
      dirty: entry.controller.isDocumentDirty(),
      zoom: entry.controller.getZoom(),
      statusSummary: entry.controller.getStatusSummary(),
    });
  } else if (entry.kind === "wiki") {
    tabWorkspace.updateTabMeta(docId, {
      dirty: entry.controller.isDocumentDirty(),
      statusSummary: entry.controller.getStatusSummary(),
    });
  } else if (entry.kind === "viewer") {
    tabWorkspace.updateTabMeta(docId, {
      dirty: false,
      zoom: entry.controller.getZoom(),
      statusSummary: entry.controller.getStatusSummary(),
    });
  } else if (entry.kind === "editor") {
    tabWorkspace.updateTabMeta(docId, {
      dirty: entry.controller.isDirty(),
      statusSummary: entry.controller.getStatusSummary(),
    });
  }
}

function buildEditorTabSaveOptions(
  entry: Extract<OpenDocumentTabEntry, { kind: "editor" }>,
  options?: { includeCloseToast?: boolean; includeRequestCloseTab?: boolean },
) {
  return {
    expectedSessionId: state.session?.session_id,
    runWithJitAuth,
    onDirtyChanged: (docId: string, dirty: boolean) => {
      recordUserActivity();
      tabWorkspace.updateTabMeta(docId, { dirty });
    },
    onDocumentSaved: (res: { document_session_id: string; rotated: boolean }) => {
      handleDocumentFullSaveCompleted(res.document_session_id);
      showToast(res.rotated ? "Saved & key rotated" : "Saved", "success");
      void refreshSnapshot();
    },
    onDocumentClosed: (docId: string) => {
      cleanupClosedTabLocally(docId);
      if (options?.includeCloseToast) {
        showToast("Document closed", "info");
      }
      void refreshSnapshot();
      void workspaceBrowser.refreshEditLeases();
    },
    ...(options?.includeRequestCloseTab
      ? {
          onRequestCloseTab: (targetDocId: string) => {
            void tabWorkspace.requestCloseTab(targetDocId);
          },
        }
      : {}),
    canRefreshWorkspaceKeys: () =>
      canRotateWorkspaceKeysById(
        resolveWorkspaceIdForDocumentSession(entry.docId),
      ),
    onRefreshWorkspaceKeys: () => {
      const wsId = resolveWorkspaceIdForDocumentSession(entry.docId);
      if (wsId) {
        openWorkspaceKeyRefreshModalById(wsId);
      }
    },
    onConflictStateChanged: (docId: string, inConflict: boolean) => {
      handleConflictStateChanged(docId, inConflict);
    },
    onConflictSaveAsCopy: (docId: string) => handleConflictSaveAsCopy(docId),
    onConflictReloadLatest: (docId: string) =>
      handleConflictReloadLatest(docId),
    onConflictRequestOverwrite: (docId: string) => {
      handleConflictRequestOverwrite(docId);
    },
    onSessionEnded: (err: unknown) => {
      handleConflictActionSessionTeardown(err);
    },
  };
}

function renderEditorTabWrapper(entry: Extract<OpenDocumentTabEntry, { kind: "editor" }>): void {
  // Pass `false` for global outer busy so persistent editor tab panes are never
  // frozen by `runAction`'s `state.busy` during initial open or unrelated hub/sibling
  // tab actions. `EditorViewportController` and `EditorSaveControlsController` manage
  // their own per-tab busy state for save/edit/health actions.
  const card = entry.controller.renderCard(
    false,
    () => {
      renderEditorTabWrapper(entry);
      refreshTabHeaderAndStatus(entry.docId);
    },
    buildEditorTabSaveOptions(entry, {
      includeCloseToast: true,
      includeRequestCloseTab: true,
    }),
  );
  entry.wrapperEl.replaceChildren(card);
  entry.controller.mountWatermark();
  refreshTabHeaderAndStatus(entry.docId);
}

async function saveTabById(tabId: string): Promise<boolean> {
  const entry = openTabEntries.get(tabId);
  if (!entry) {
    return false;
  }
  if (entry.kind === "lok") {
    return entry.controller.saveDocumentAsync(false);
  }
  if (entry.kind === "wiki") {
    return entry.controller.saveDocumentAsync(false);
  }
  if (entry.kind === "editor") {
    return entry.controller.saveDocumentAsync(
      () => {
        renderEditorTabWrapper(entry);
      },
      buildEditorTabSaveOptions(entry),
      false,
    );
  }
  return true;
}

function openShareDocumentModal(target: ShareDocumentTarget): void {
  if (!isWorkspaceUnlocked() || isDisplayProtectionBlocked()) {
    return;
  }
  devicesSettingsPanel.teardown("share_modal", {
    preserveAffectedWorkspaces: true,
  });
  state.settingsModalOpen = false;
  contextualModal.close();
  moveModal.close("share_modal");
  keyRefreshModal.close("share_modal");
  draftConflictModal.close(false);
  overwriteConflictModal.close("share_modal", false);
  editLeaseModal.close("share_modal", false);
  void shareModal.open({
    workspaceId: target.workspaceId,
    resourceId: target.resourceId,
    filename: target.filename,
    deviceId: target.deviceId ?? workspaceBrowser.getActiveDeviceId(),
  });
}

function openMoveItemModal(target: MoveItemTarget): void {
  if (!isWorkspaceUnlocked() || isDisplayProtectionBlocked()) {
    return;
  }
  devicesSettingsPanel.teardown("move_modal", {
    preserveAffectedWorkspaces: true,
  });
  state.settingsModalOpen = false;
  contextualModal.close();
  shareModal.close("move_modal");
  keyRefreshModal.close("move_modal");
  draftConflictModal.close(false);
  overwriteConflictModal.close("move_modal", false);
  editLeaseModal.close("move_modal", false);
  moveModal.open({
    ...target,
    deviceId: target.deviceId ?? workspaceBrowser.getActiveDeviceId(),
  });
}

function openWorkspaceKeyRefreshModal(target: WorkspaceKeyRefreshTarget): void {
  if (!isWorkspaceUnlocked() || isDisplayProtectionBlocked()) {
    return;
  }
  devicesSettingsPanel.teardown("key_refresh_modal", {
    preserveAffectedWorkspaces: true,
  });
  state.settingsModalOpen = false;
  contextualModal.close();
  shareModal.close("key_refresh_modal");
  moveModal.close("key_refresh_modal");
  draftConflictModal.close(false);
  overwriteConflictModal.close("key_refresh_modal", false);
  editLeaseModal.close("key_refresh_modal", false);
  keyRefreshModal.open({
    ...target,
    deviceId: target.deviceId ?? workspaceBrowser.getActiveDeviceId(),
  });
}

function openWorkspaceKeyRefreshModalById(workspaceId: string): void {
  const activeTree = workspaceBrowser.getActiveTree();
  const isActive = activeTree !== null && activeTree.workspace_id === workspaceId;
  openWorkspaceKeyRefreshModal({
    workspaceId,
    workspaceDisplayName: resolveWorkspaceDisplayLabel(workspaceId),
    staleReason: isActive ? activeTree.wkek_stale_reason : null,
    staleSince: isActive ? activeTree.wkek_stale_since : null,
  });
}

function openWorkspaceKeyRefreshModalFromActiveTree(): void {
  const activeTree = workspaceBrowser.getActiveTree();
  if (!activeTree || activeTree.caller_can_rotate_wkek !== true) {
    return;
  }
  openWorkspaceKeyRefreshModalById(activeTree.workspace_id);
}

function handleShareDocumentTab(tab: DocumentTabDescriptor): void {
  openShareDocumentModal({
    workspaceId: tab.workspaceId,
    resourceId: tab.resourceId,
    filename: tab.filename,
    deviceId: workspaceBrowser.getActiveDeviceId(),
  });
}

function handleInDocSearch(
  tabId: string,
  query: string,
  focusMatch = false,
): void {
  const entry = openTabEntries.get(tabId);
  if (!entry) {
    return;
  }
  if (entry.kind === "wiki") {
    const matches = entry.controller.findInDocument(query, focusMatch);
    if (query.trim()) {
      tabWorkspace.updateTabMeta(tabId, {
        statusSummary: `${matches} match${matches === 1 ? "" : "es"} · ${entry.controller.getStatusSummary()}`,
      });
    } else {
      refreshTabHeaderAndStatus(tabId);
    }
  } else if (entry.kind === "editor") {
    const matches = entry.controller.findInDocument(query, focusMatch);
    if (query.trim()) {
      tabWorkspace.updateTabMeta(tabId, {
        statusSummary: `${matches} match${matches === 1 ? "" : "es"} · ${entry.controller.getStatusSummary()}`,
      });
    } else {
      refreshTabHeaderAndStatus(tabId);
    }
  }
}

function handleTabZoomChange(tabId: string, zoom: number): void {
  const entry = openTabEntries.get(tabId);
  if (!entry) {
    return;
  }
  if (entry.kind === "lok") {
    void entry.controller.setZoom(zoom);
    tabWorkspace.updateTabMeta(tabId, {
      zoom,
      statusSummary: entry.controller.getStatusSummary(),
    });
  } else if (entry.kind === "viewer") {
    entry.controller.setZoom(zoom);
    tabWorkspace.updateTabMeta(tabId, {
      zoom,
      statusSummary: entry.controller.getStatusSummary(),
    });
  } else {
    tabWorkspace.updateTabMeta(tabId, { zoom });
  }
}

function createPerTabViewerController(docId: string): SecureViewerController {
  const ctrl = new SecureViewerController({
    printDlpCoordinator,
    isActivePane: () => isTabPaneCurrentlyActive(docId),
    onStatusNotice: (message) => {
      showToast(message, "info");
    },
    onError: (message) => {
      setBanner(null, message);
      render();
    },
    onDocumentClosed: () => {
      cleanupClosedTabLocally(docId);
      void refreshSnapshot();
    },
    onRequestCloseTab: (targetDocId) => {
      void tabWorkspace.requestCloseTab(targetDocId);
    },
    onViewportOpen: (documentSessionId) => {
      mountPerTabWatermarkForHost(
        documentSessionId,
        ctrl.getWatermarkHostElement(),
      );
    },
    onViewportPurged: () => {
      const current = openTabEntries.get(docId);
      if (!current || current.controller === ctrl) {
        destroyPerTabWatermark(docId, false);
      }
    },
    onViewStateChanged: () => {
      refreshTabHeaderAndStatus(docId);
    },
  });
  return ctrl;
}

function createPerTabWikiController(docId: string): MarkdownWikiController {
  let trackedDocId = docId;
  const ctrl: MarkdownWikiController = new MarkdownWikiController({
    printDlpCoordinator,
    isActivePane: (): boolean =>
      isTabPaneCurrentlyActive(
        ctrl.getDisplayedDocumentSessionId() ?? trackedDocId,
      ),
    onStatusNotice: (message) => {
      showToast(message, "info");
    },
    onError: (message) => {
      setBanner(null, message);
      render();
    },
    onDocumentClosed: (closedDocId) => {
      cleanupClosedTabLocally(closedDocId);
      void refreshSnapshot();
      void workspaceBrowser.refreshEditLeases();
    },
    onRequestCloseTab: (targetDocId) => {
      void tabWorkspace.requestCloseTab(targetDocId);
    },
    onViewportOpen: (documentSessionId) => {
      trackedDocId = documentSessionId;
      mountWikiWatermarkForDocument(documentSessionId, ctrl);
    },
    onViewportPurged: () => {
      const current = openTabEntries.get(docId);
      if (!current || current.controller === ctrl) {
        destroyPerTabWatermark(docId, false);
      }
      const rekeyedIds = new Set<string>();
      if (trackedDocId !== docId) {
        rekeyedIds.add(trackedDocId);
      }
      const activeDocId = ctrl.getDisplayedDocumentSessionId();
      if (activeDocId && activeDocId !== docId) {
        rekeyedIds.add(activeDocId);
      }
      for (const candidateId of rekeyedIds) {
        const rekeyed = openTabEntries.get(candidateId);
        if (!rekeyed || rekeyed.controller === ctrl) {
          destroyPerTabWatermark(candidateId, false);
        }
      }
    },
    onDirtyChanged: (dirtyDocId, dirty) => {
      recordUserActivity();
      tabWorkspace.updateTabMeta(dirtyDocId, { dirty });
    },
    onContentEdited: (editedDocId) => {
      recordUserActivity();
      draftAutosave.notifyContentEdited(editedDocId);
    },
    onViewStateChanged: () => {
      refreshTabHeaderAndStatus(
        ctrl.getDisplayedDocumentSessionId() ?? trackedDocId,
      );
    },
    onDocumentSaved: (res) => {
      handleDocumentFullSaveCompleted(res.document_session_id);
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
    canRefreshWorkspaceKeys: () =>
      canRotateWorkspaceKeysById(resolveWorkspaceIdForDocumentSession(docId)),
    onRefreshWorkspaceKeys: () => {
      const wsId = resolveWorkspaceIdForDocumentSession(docId);
      if (wsId) {
        openWorkspaceKeyRefreshModalById(wsId);
      }
    },
    onWorkspaceKeysStaleError: (workspaceId) => {
      setWorkspaceKeysStaleBanner(
        workspaceId,
        canRotateWorkspaceKeysById(workspaceId),
      );
      showToast(WORKSPACE_KEYS_STALE_ERROR_MESSAGE, "warning");
      render();
    },
    onConflictStateChanged: (conflictDocId, inConflict) => {
      handleConflictStateChanged(conflictDocId, inConflict);
    },
    onConflictSaveAsCopy: (conflictDocId) =>
      handleConflictSaveAsCopy(conflictDocId),
    onConflictReloadLatest: (conflictDocId) =>
      handleConflictReloadLatest(conflictDocId),
    onConflictRequestOverwrite: (conflictDocId) => {
      handleConflictRequestOverwrite(conflictDocId);
    },
    onSessionEnded: (err) => {
      handleConflictActionSessionTeardown(err);
    },
  });
  ctrl.setWorkspaceTree(workspaceBrowser.getActiveTree());
  return ctrl;
}

function createPerTabLokController(docId: string): LokEditorController {
  let trackedDocId = docId;
  const ctrl: LokEditorController = new LokEditorController({
    printDlpCoordinator,
    isActivePane: (): boolean =>
      isTabPaneCurrentlyActive(
        ctrl.getDisplayedDocumentSessionId() ?? trackedDocId,
      ),
    onStatusNotice: (message) => {
      showToast(message, "info");
    },
    onError: (message) => {
      setBanner(null, message);
      render();
    },
    onWorkspaceKeysStaleError: (workspaceId) => {
      setWorkspaceKeysStaleBanner(
        workspaceId,
        canRotateWorkspaceKeysById(workspaceId),
      );
      showToast(WORKSPACE_KEYS_STALE_ERROR_MESSAGE, "warning");
      render();
    },
    canRefreshWorkspaceKeys: () =>
      canRotateWorkspaceKeysById(resolveWorkspaceIdForDocumentSession(docId)),
    onRefreshWorkspaceKeys: (workspaceId) => {
      openWorkspaceKeyRefreshModalById(workspaceId);
    },
    onConflictStateChanged: (conflictDocId, inConflict) => {
      handleConflictStateChanged(conflictDocId, inConflict);
    },
    onConflictSaveAsCopy: (conflictDocId) =>
      handleConflictSaveAsCopy(conflictDocId),
    onConflictReloadLatest: (conflictDocId) =>
      handleConflictReloadLatest(conflictDocId),
    onConflictRequestOverwrite: (conflictDocId) => {
      handleConflictRequestOverwrite(conflictDocId);
    },
    onSessionEnded: (err) => {
      handleConflictActionSessionTeardown(err);
    },
    onDocumentClosed: (closedDocId) => {
      cleanupClosedTabLocally(closedDocId);
      void refreshSnapshot();
      void workspaceBrowser.refreshEditLeases();
    },
    onRequestCloseTab: (targetDocId) => {
      void tabWorkspace.requestCloseTab(targetDocId);
    },
    onViewportOpen: (documentSessionId) => {
      trackedDocId = documentSessionId;
      mountLokWatermarkForDocument(documentSessionId, ctrl);
    },
    onViewportPurged: () => {
      const current = openTabEntries.get(docId);
      if (!current || current.controller === ctrl) {
        destroyPerTabWatermark(docId, false);
      }
      const rekeyedIds = new Set<string>();
      if (trackedDocId !== docId) {
        rekeyedIds.add(trackedDocId);
      }
      const activeDocId = ctrl.getDisplayedDocumentSessionId();
      if (activeDocId && activeDocId !== docId) {
        rekeyedIds.add(activeDocId);
      }
      for (const candidateId of rekeyedIds) {
        const rekeyed = openTabEntries.get(candidateId);
        if (!rekeyed || rekeyed.controller === ctrl) {
          destroyPerTabWatermark(candidateId, false);
        }
      }
    },
    onDirtyChanged: (dirtyDocId, dirty) => {
      recordUserActivity();
      tabWorkspace.updateTabMeta(dirtyDocId, { dirty });
    },
    onContentEdited: (editedDocId) => {
      recordUserActivity();
      draftAutosave.notifyContentEdited(editedDocId);
    },
    onViewStateChanged: () => {
      refreshTabHeaderAndStatus(
        ctrl.getDisplayedDocumentSessionId() ?? trackedDocId,
      );
    },
    onDocumentSaved: (res) => {
      handleDocumentFullSaveCompleted(res.document_session_id);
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
  ctrl.setDisplayProtectionBlocked(isDisplayProtectionBlocked());
  return ctrl;
}

type RegisterDocumentTabResult = "created" | "duplicate_focused" | "ineligible";

function isDocumentEligibleForTabRegistration(
  docId: string,
  expectedTeardownGen?: number,
): boolean {
  if (
    expectedTeardownGen !== undefined &&
    expectedTeardownGen !== globalTeardownGeneration
  ) {
    return false;
  }
  if (!isWorkspaceUnlocked() || isDisplayProtectionBlocked()) {
    return false;
  }
  return Boolean(
    state.session?.open_document_sessions.some(
      (d) => d.document_session_id === docId,
    ),
  );
}

function disposeLocalTabEntryOnly(entry: OpenDocumentTabEntry): void {
  if (entry.kind === "viewer") {
    entry.controller.dispose();
  } else if (entry.kind === "editor") {
    entry.controller.wipeForPurge("duplicate_tab_open");
    entry.wrapperEl.replaceChildren();
  } else if (entry.kind === "lok") {
    entry.controller.purgeLocalOnly("duplicate_tab_open");
  } else if (entry.kind === "wiki") {
    entry.controller.purgeLocalOnly("duplicate_tab_open", false);
  }
}

function disposeDuplicateTabEntryAndRustSession(
  entry: OpenDocumentTabEntry,
): void {
  const docId = entry.docId;
  destroyPerTabWatermark(docId, true);
  watermarkCoordinator.clearDocument(docId);
  if (entry.kind === "lok") {
    entry.controller.purgeLocalOnly("duplicate_tab_open");
    void lokCloseDocument({
      document_session_id: docId,
      close_document_session: true,
    })
      .catch(() => closeDocumentSession({ document_session_id: docId }))
      .catch(() => {});
  } else if (entry.kind === "wiki") {
    entry.controller.purgeLocalOnly("duplicate_tab_open", false);
    void editorIoCloseDocument({
      document_session_id: docId,
      close_document_session: true,
    })
      .catch(() =>
        closeViewOnlyDocument({
          document_session_id: docId,
          expected_session_id: state.session?.session_id,
        }),
      )
      .catch(() => closeDocumentSession({ document_session_id: docId }))
      .catch(() => {});
  } else if (entry.kind === "viewer") {
    entry.controller.dispose();
    void closeViewOnlyDocument({
      document_session_id: docId,
      expected_session_id: state.session?.session_id,
    })
      .catch(() => closeDocumentSession({ document_session_id: docId }))
      .catch(() => {});
  } else if (entry.kind === "editor") {
    entry.controller.wipeForPurge("duplicate_tab_open");
    entry.wrapperEl.replaceChildren();
    void editorIoCloseDocument({
      document_session_id: docId,
      close_document_session: true,
    })
      .catch(() => closeDocumentSession({ document_session_id: docId }))
      .catch(() => {});
  }
}

function registerDocumentTab(
  doc: OpenDocumentSessionDto,
  entry: OpenDocumentTabEntry,
  options?: {
    openToSide?: boolean;
    expectedTeardownGen?: number;
    skipDraftProbe?: boolean;
    openedReadOnly?: boolean;
    editLeasePresence?: TabEditLeasePresence | null;
  },
): RegisterDocumentTabResult {
  const docId = doc.document_session_id;
  // Step 1 (Eligibility gate — FIRST): Reject zombie tab registration if lock,
  // logout, idle timeout, workspace switch/purge, or capture-protection loss raced mid-open.
  if (
    !isDocumentEligibleForTabRegistration(docId, options?.expectedTeardownGen)
  ) {
    if (!openTabEntries.has(docId)) {
      disposeDuplicateTabEntryAndRustSession(entry);
    } else {
      disposeLocalTabEntryOnly(entry);
    }
    return "ineligible";
  }

  // Step 2 (Duplicate docId): Dispose ONLY the redundant newly constructed local
  // controller without touching the existing live tab's watermark or Rust session.
  if (openTabEntries.has(docId)) {
    disposeLocalTabEntryOnly(entry);
    if (options?.openToSide) {
      tabWorkspace.openTabToSide(docId);
    } else {
      tabWorkspace.activateTab(docId);
    }
    return "duplicate_focused";
  }

  const initialStatus =
    entry.kind === "lok"
      ? entry.controller.getStatusSummary()
      : entry.kind === "wiki"
        ? entry.controller.getStatusSummary()
        : entry.kind === "viewer"
          ? entry.controller.getStatusSummary()
          : entry.controller.getStatusSummary();
  const desc: DocumentTabDescriptor = {
    tabId: docId,
    documentSessionId: docId,
    workspaceId: doc.workspace_id,
    resourceId: doc.resource_id,
    filename: doc.original_filename,
    virtualPath: doc.virtual_path,
    mimeHint: doc.mime_hint,
    iconKind: deriveTabIconKind(doc.original_filename, doc.mime_hint),
    kind: entry.kind,
    accessMode: doc.access_mode,
    dirty: false,
    hasLocalDraft: false,
    openedReadOnly: Boolean(options?.openedReadOnly),
    editLeasePresence:
      options?.editLeasePresence !== undefined
        ? options.editLeasePresence
        : entry.kind === "viewer" ||
            options?.openedReadOnly ||
            doc.access_mode !== "editable"
          ? null
          : resolveEditLeasePresenceForOpenedDoc(doc),
    zoom: 1.0,
    statusSummary: initialStatus,
    watermarkVerified: Boolean(
      watermarkCoordinator.getSpec(docId)?.server_verified,
    ),
    tamperLocked: watermarkCoordinator.isTamperLocked(docId),
  };
  const bodyEl =
    entry.kind === "editor"
      ? entry.wrapperEl
      : entry.controller.getElement();
  const refs = tabWorkspace.createDocumentTabPane(desc, bodyEl);
  entry.paneEl = refs.paneEl;
  openTabEntries.set(docId, entry);
  const { created } = tabWorkspace.openOrFocusTab(desc, refs.paneEl, options);
  if (!created) {
    openTabEntries.delete(docId);
    disposeDuplicateTabEntryAndRustSession(entry);
    return "duplicate_focused";
  }
  registerAutosaveForTab(doc, entry);
  if (!options?.skipDraftProbe && doc.access_mode === "editable") {
    void probeRecoverableDraftForTab(
      doc,
      options?.expectedTeardownGen ?? globalTeardownGeneration,
    );
  }
  return "created";
}

function getFocusedOrActiveLokController(): LokEditorController | null {
  const focusedId = tabWorkspace.getFocusedPaneTabId();
  const focused = openTabEntries.get(focusedId);
  if (focused?.kind === "lok") {
    return focused.controller;
  }
  const active = openTabEntries.get(tabWorkspace.getActiveTabId());
  if (active?.kind === "lok") {
    return active.controller;
  }
  for (const entry of openTabEntries.values()) {
    if (entry.kind === "lok") {
      return entry.controller;
    }
  }
  return null;
}

function getFocusedOrActiveWikiController(): MarkdownWikiController | null {
  const focusedId = tabWorkspace.getFocusedPaneTabId();
  const focused = openTabEntries.get(focusedId);
  if (focused?.kind === "wiki") {
    return focused.controller;
  }
  const active = openTabEntries.get(tabWorkspace.getActiveTabId());
  if (active?.kind === "wiki") {
    return active.controller;
  }
  for (const entry of openTabEntries.values()) {
    if (entry.kind === "wiki") {
      return entry.controller;
    }
  }
  return null;
}

function getFocusedOrActiveViewerController(): SecureViewerController | null {
  const focusedId = tabWorkspace.getFocusedPaneTabId();
  const focused = openTabEntries.get(focusedId);
  if (focused?.kind === "viewer") {
    return focused.controller;
  }
  const active = openTabEntries.get(tabWorkspace.getActiveTabId());
  if (active?.kind === "viewer") {
    return active.controller;
  }
  for (const entry of openTabEntries.values()) {
    if (entry.kind === "viewer") {
      return entry.controller;
    }
  }
  return null;
}

// Multi-tab facades preserving exact controller ergonomics across all open document tabs
const viewerController = {
  getDisplayedDocumentSessionId: () =>
    getFocusedOrActiveViewerController()?.getDisplayedDocumentSessionId() ?? null,
  getActiveDocumentSessionId: () =>
    getFocusedOrActiveViewerController()?.getActiveDocumentSessionId() ?? null,
  purgeLocalOnly: async (reason: string) => {
    const tasks: Promise<unknown>[] = [];
    for (const entry of openTabEntries.values()) {
      if (entry.kind === "viewer") {
        tasks.push(entry.controller.purgeLocalOnly(reason));
      }
    }
    await Promise.all(tasks);
  },
  purgeDocumentLocalOnly: async (docId: string, reason: string) => {
    const entry = openTabEntries.get(docId);
    if (entry?.kind === "viewer") {
      await entry.controller.purgeLocalOnly(reason);
    }
  },
};

const wikiController = {
  getDisplayedDocumentSessionId: () =>
    getFocusedOrActiveWikiController()?.getDisplayedDocumentSessionId() ?? null,
  getActiveDocumentSessionId: () =>
    getFocusedOrActiveWikiController()?.getActiveDocumentSessionId() ?? null,
  getMode: () => getFocusedOrActiveWikiController()?.getMode() ?? null,
  setWorkspaceTree: (tree: ReturnType<typeof workspaceBrowser.getActiveTree>) => {
    for (const entry of openTabEntries.values()) {
      if (entry.kind === "wiki") {
        entry.controller.setWorkspaceTree(tree);
      }
    }
  },
  purgeLocalOnly: (reason: string, clearTree = false) => {
    for (const entry of openTabEntries.values()) {
      if (entry.kind === "wiki") {
        entry.controller.purgeLocalOnly(reason, clearTree);
      }
    }
  },
  purgeDocumentLocalOnly: (docId: string, reason: string, clearTree = false) => {
    const entry = openTabEntries.get(docId);
    if (entry?.kind === "wiki") {
      entry.controller.purgeLocalOnly(reason, clearTree);
    }
  },
  syncWatermarkSpec: (docId: string, spec: WatermarkSpecDto) => {
    const entry = openTabEntries.get(docId);
    if (entry?.kind === "wiki") {
      entry.controller.syncWatermarkSpec(docId, spec);
    }
  },
  syncWatermarkError: (docId: string, errMsg: string) => {
    const entry = openTabEntries.get(docId);
    if (entry?.kind === "wiki") {
      entry.controller.syncWatermarkError(docId, errMsg);
    }
  },
  lockFailClosed: (docId: string, reason: string) => {
    const entry = openTabEntries.get(docId);
    if (entry?.kind === "wiki") {
      entry.controller.lockFailClosed(docId, reason);
    }
  },
  triggerSave: (rotateKey = false) =>
    getFocusedOrActiveWikiController()?.triggerSave(rotateKey) ?? false,
};

const lokController = {
  getDisplayedDocumentSessionId: () =>
    getFocusedOrActiveLokController()?.getDisplayedDocumentSessionId() ?? null,
  getActiveDocumentSessionId: () =>
    getFocusedOrActiveLokController()?.getActiveDocumentSessionId() ?? null,
  hasCanvasFocus: () => {
    for (const entry of openTabEntries.values()) {
      if (entry.kind === "lok" && entry.controller.hasCanvasFocus()) {
        return true;
      }
    }
    return false;
  },
  focusCanvas: () => {
    getFocusedOrActiveLokController()?.focusCanvas();
  },
  setDisplayProtectionBlocked: (blocked: boolean) => {
    for (const entry of openTabEntries.values()) {
      if (entry.kind === "lok") {
        entry.controller.setDisplayProtectionBlocked(blocked);
      }
    }
  },
  purgeLocalOnly: (reason: string) => {
    for (const entry of openTabEntries.values()) {
      if (entry.kind === "lok") {
        entry.controller.purgeLocalOnly(reason);
      }
    }
  },
  purgeDocumentLocalOnly: (docId: string, reason: string) => {
    const entry = openTabEntries.get(docId);
    if (entry?.kind === "lok") {
      entry.controller.purgeLocalOnly(reason);
    }
  },
  syncWatermarkSpec: (docId: string, spec: WatermarkSpecDto) => {
    const entry = openTabEntries.get(docId);
    if (entry?.kind === "lok") {
      entry.controller.syncWatermarkSpec(docId, spec);
    }
  },
  syncWatermarkError: (docId: string, errMsg: string) => {
    const entry = openTabEntries.get(docId);
    if (entry?.kind === "lok") {
      entry.controller.syncWatermarkError(docId, errMsg);
    }
  },
  lockViewportFailClosed: (docId: string, reason: string) => {
    const entry = openTabEntries.get(docId);
    if (entry?.kind === "lok") {
      entry.controller.lockViewportFailClosed(docId, reason);
    }
  },
  triggerSave: (rotateKey = false) =>
    getFocusedOrActiveLokController()?.triggerSave(rotateKey) ?? false,
};

const workspaceBrowser = new WorkspaceBrowserController({
  getSession: () => state.session,
  isBusy: () => state.busy,
  runAction,
  setBanner,
  showToast,
  openContextualModal: (cfg) => {
    devicesSettingsPanel.teardown("contextual_modal", {
      preserveAffectedWorkspaces: true,
    });
    state.settingsModalOpen = false;
    shareModal.close("contextual_modal");
    moveModal.close("contextual_modal");
    keyRefreshModal.close("contextual_modal");
    draftConflictModal.close(false);
    overwriteConflictModal.close("contextual_modal", false);
    editLeaseModal.close("contextual_modal", false);
    contextualModal.open(cfg);
  },
  runWithJitAuth,
  refreshSnapshot,
  onWorkspacePurge: handleWorkspacePurge,
  onOpenDocument: handleOpenDocument,
  onFocusOpenDocument: (documentSessionId) => {
    if (tabWorkspace.getTab(documentSessionId)) {
      tabWorkspace.activateTab(documentSessionId);
      return;
    }
    const existingDoc = state.session?.open_document_sessions.find(
      (d) => d.document_session_id === documentSessionId,
    );
    if (existingDoc) {
      void focusOrMountExistingSession(existingDoc);
    }
  },
  onOpenDocumentToSide: async (workspaceId, resourceId, deviceId, hint) => {
    if (hint?.openDocumentSessionId && tabWorkspace.getTab(hint.openDocumentSessionId)) {
      tabWorkspace.openTabToSide(hint.openDocumentSessionId);
      return true;
    }
    const existingTab = tabWorkspace.findTabByResource(workspaceId, resourceId);
    if (existingTab) {
      tabWorkspace.openTabToSide(existingTab.tabId);
      return true;
    }
    return handleOpenDocument(workspaceId, resourceId, deviceId, undefined, {
      effectivePermission: hint?.effectivePermission ?? "view_only",
      filename: hint?.filename ?? "Document",
      openToSide: true,
    });
  },
  onCloseDocument: async (documentSessionId) => {
    if (tabWorkspace.getTab(documentSessionId)) {
      await tabWorkspace.requestCloseTab(documentSessionId);
      return;
    }
    await handleCloseDocument(documentSessionId);
  },
  onRecoverDraft: (draft) => handleRecoverDraftFromHub(draft),
  onShareDocument: (target) => {
    openShareDocumentModal(target);
  },
  onOpenMoveModal: (item, tree) => {
    openMoveItemModal({
      workspaceId: tree.workspace_id,
      itemKind: item.kind,
      itemName: item.name,
      sourcePath: item.virtualPath,
      tree,
      deviceId: workspaceBrowser.getActiveDeviceId(),
    });
  },
  onItemsRenamedOrMoved: async (workspaceId, itemKind, oldPath, newPath) => {
    await syncOpenTabsAfterRenameOrMove(workspaceId, itemKind, oldPath, newPath);
  },
  onItemsDeleted: async (workspaceId, targetPath, itemKind) => {
    await closeDocumentTabsForDeletedPaths(workspaceId, targetPath, itemKind);
  },
  onTreeUpdated: (tree) => {
    wikiController.setWorkspaceTree(tree);
    if (
      tree !== null &&
      !tree.security_alert_code &&
      state.verificationAlertCode !== null &&
      isWorkspaceIntegrityError({
        code: state.verificationAlertCode,
        message: "",
      })
    ) {
      state.verificationAlertCode = null;
    }
    updateAmbientHealthDom();
  },
  onSyncSnapshotChanged: () => {
    updateAmbientHealthDom();
  },
  onWorkspaceKeysStaleError: (workspaceId, canRotate) => {
    setWorkspaceKeysStaleBanner(workspaceId, canRotate);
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

function setBanner(
  notice: string | null,
  error: string | null,
  options?: {
    actionKind?: "refresh_workspace_keys";
    workspaceId?: string;
  },
): void {
  state.notice = notice;
  state.error = error;
  state.errorActionKind =
    error && options?.actionKind ? options.actionKind : null;
  state.errorWorkspaceId =
    error && options?.workspaceId ? options.workspaceId : null;
}

function setWorkspaceKeysStaleBanner(
  workspaceId: string | undefined,
  canRotate: boolean,
): void {
  setBanner(
    null,
    WORKSPACE_KEYS_STALE_ERROR_MESSAGE,
    workspaceId
      ? {
          actionKind: canRotate ? "refresh_workspace_keys" : undefined,
          workspaceId,
        }
      : undefined,
  );
}

function clearWorkspaceScopedStaleErrorBanner(
  preserveWorkspaceId?: string,
): void {
  if (
    (state.errorActionKind === "refresh_workspace_keys" ||
      state.error === WORKSPACE_KEYS_STALE_ERROR_MESSAGE) &&
    (!preserveWorkspaceId || state.errorWorkspaceId !== preserveWorkspaceId)
  ) {
    setBanner(state.notice, null);
  }
}

interface MountedWatermarkEntry {
  controller: WatermarkController;
  persistFailClosedOnRerender: boolean;
}

interface MountedViewerWatermarkEntry extends MountedWatermarkEntry {
  docId: string;
}

const watermarkControllers = new Map<string, MountedWatermarkEntry>();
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
  syncEditorWatermarkSpec: (docId, spec) => {
    syncEditorWatermarkSpec(docId, spec);
    const entry = openTabEntries.get(docId);
    if (entry?.kind === "editor") {
      entry.controller.syncWatermarkSpec(docId, spec);
    }
  },
  syncEditorWatermarkError: (docId, errorMessage) => {
    syncEditorWatermarkError(docId, errorMessage);
    const entry = openTabEntries.get(docId);
    if (entry?.kind === "editor") {
      entry.controller.syncWatermarkError(docId, errorMessage);
      renderEditorTabWrapper(entry);
    }
  },
  lockEditorViewportFailClosed: (docId, reason) => {
    lockEditorViewportFailClosed(docId, reason);
    const entry = openTabEntries.get(docId);
    if (entry?.kind === "editor") {
      entry.controller.lockViewportFailClosed(docId, reason);
      renderEditorTabWrapper(entry);
    }
  },
  getDisplayedViewerDocId: () => viewerController.getDisplayedDocumentSessionId(),
  purgeViewerLocalOnly: (reason) => viewerController.purgeLocalOnly(reason),
  purgeViewerDocumentLocalOnly: (docId, reason) =>
    viewerController.purgeDocumentLocalOnly(docId, reason),
  getDisplayedWikiDocId: () => wikiController.getDisplayedDocumentSessionId(),
  purgeWikiLocalOnly: (reason) => wikiController.purgeLocalOnly(reason, false),
  purgeWikiDocumentLocalOnly: (docId, reason) =>
    wikiController.purgeDocumentLocalOnly(docId, reason, false),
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
  purgeLokDocumentLocalOnly: (docId, reason) =>
    lokController.purgeDocumentLocalOnly(docId, reason),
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
    tabWorkspace.updateTabMeta(docId, { tamperLocked: true });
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

async function purgeAllTabsAndExitFocusMode(reason: string): Promise<void> {
  globalTeardownGeneration += 1;
  inFlightDocumentOpens.clear();
  inFlightDraftRestores.clear();
  inFlightDraftDiscards.clear();
  inFlightConflictResolutions.clear();
  tabRecoveryState.clear();
  draftConflictModal.close(false);
  overwriteConflictModal.close(reason, false);
  editLeaseModal.close(reason, false);
  draftAutosave.cancelAll(reason);
  tabWorkspace.purgeAllForGlobalTeardown();
  syncNativeFullscreenBestEffort(false);

  const viewerPurges: Promise<unknown>[] = [];
  for (const [docId, entry] of Array.from(openTabEntries.entries())) {
    destroyPerTabWatermark(docId, true);
    if (entry.kind === "lok") {
      entry.controller.purgeLocalOnly(reason);
    } else if (entry.kind === "wiki") {
      entry.controller.purgeLocalOnly(reason, true);
    } else if (entry.kind === "viewer") {
      entry.controller.dispose();
      viewerPurges.push(entry.controller.purgeLocalOnly(reason));
    } else if (entry.kind === "editor") {
      entry.controller.wipeForPurge(reason);
      entry.wrapperEl.replaceChildren();
    }
  }
  openTabEntries.clear();
  wipeEditorViewportForPurge(reason);
  await Promise.all(viewerPurges);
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
      shareModal.close();
      moveModal.close();
      keyRefreshModal.close("display_protection_blocked");
      devicesSettingsPanel.teardown("display_protection_blocked");
      draftConflictModal.close(false);
      overwriteConflictModal.close("display_protection_blocked", false);
      editLeaseModal.close("display_protection_blocked", false);
      draftAutosave.cancelAll("display_protection_blocked");
      clearAuthSecretInputs();
      void purgeAllTabsAndExitFocusMode("display_protection_blocked");
    }
  },
  purgeWorkspaceBrowser: (clearDiscovered) => {
    workspaceBrowser.purgeUiState(clearDiscovered);
  },
  destroyAllWatermarks: (clearMetadata) => {
    destroyAllWatermarks(clearMetadata);
  },
  wipeEditorViewport: (reason) => {
    void purgeAllTabsAndExitFocusMode(reason);
  },
  purgeViewerLocalOnly: (reason) => viewerController.purgeLocalOnly(reason),
  purgeWikiLocalOnly: (reason) => wikiController.purgeLocalOnly(reason, true),
  purgeLokLocalOnly: (reason) => lokController.purgeLocalOnly(reason),
  clearOpenDocumentSessions: () => {
    jitAuth.cancelActivePrompt("display_protection_failed");
    shareModal.close();
    moveModal.close();
    teardownKeyAndDevicePanels("display_protection_failed");
    contextualModal.close();
    if (state.session) {
      state.session = {
        ...state.session,
        open_document_sessions: [],
        ...(state.session.status === "authenticated"
          ? { vault_unlocked: false }
          : {}),
      };
    }
    draftConflictModal.close(false);
    overwriteConflictModal.close("display_protection_failed", false);
    editLeaseModal.close("display_protection_failed", false);
    draftAutosave.cancelAll("display_protection_failed");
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

function destroyPerTabWatermark(docId: string, clearMetadata: boolean): void {
  const entry = perTabWatermarks.get(docId);
  if (!entry) {
    return;
  }
  perTabWatermarks.delete(docId);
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

function mountPerTabWatermarkForHost(
  docId: string,
  hostEl: HTMLElement,
): void {
  destroyPerTabWatermark(docId, false);
  if (state.session?.status !== "authenticated") {
    return;
  }
  const doc = state.session.open_document_sessions.find(
    (d) => d.document_session_id === docId,
  );
  if (!doc) {
    const controller = attachFailClosedGuard(
      hostEl,
      "This document is no longer open. Display has been blocked.",
    );
    perTabWatermarks.set(docId, {
      docId,
      controller,
      persistFailClosedOnRerender: false,
    });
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
    perTabWatermarks.set(docId, {
      docId,
      controller,
      persistFailClosedOnRerender: true,
    });
    return;
  }

  if (spec) {
    const controller = attachWatermarkOverlay(hostEl, spec, {
      onFailClosed: (reason) => recordRuntimeFailClosed(docId, reason),
    });
    perTabWatermarks.set(docId, {
      docId,
      controller,
      persistFailClosedOnRerender: true,
    });
    if (controller.isFailClosed()) {
      const reason =
        controller.getFailClosedReason() ??
        "Unable to display the required security watermark. The document has been closed.";
      recordRuntimeFailClosed(docId, reason);
    }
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
    perTabWatermarks.set(docId, {
      docId,
      controller,
      persistFailClosedOnRerender: false,
    });
  }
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

function handleIneligibleWikiDocument(docId: string): void {
  if (
    state.session?.status !== "authenticated" ||
    isDisplayProtectionBlocked()
  ) {
    wikiController.purgeLocalOnly("session_inactive", false);
    return;
  }
  wikiController.purgeDocumentLocalOnly(docId, "session_inactive", false);
  cleanupClosedTabLocally(docId);
}

function mountWikiWatermarkForDocument(
  docId: string,
  targetWiki?: MarkdownWikiController,
): void {
  destroyPerTabWatermark(docId, false);
  if (
    state.session?.status !== "authenticated" ||
    isDisplayProtectionBlocked()
  ) {
    wikiController.purgeLocalOnly("session_inactive", true);
    return;
  }
  const entry = openTabEntries.get(docId);
  const ctrl =
    targetWiki ?? (entry?.kind === "wiki" ? entry.controller : null);
  if (!ctrl) {
    return;
  }
  const hostEl = ctrl.getWatermarkHostElement();
  const doc = state.session.open_document_sessions.find(
    (d) => d.document_session_id === docId,
  );
  if (!doc) {
    const controller = attachFailClosedGuard(
      hostEl,
      "This page is no longer open. Display has been blocked.",
    );
    perTabWatermarks.set(docId, {
      docId,
      controller,
      persistFailClosedOnRerender: false,
    });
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
    perTabWatermarks.set(docId, {
      docId,
      controller,
      persistFailClosedOnRerender: true,
    });
    return;
  }

  if (spec) {
    ctrl.syncWatermarkSpec(docId, spec);
    const controller = attachWatermarkOverlay(hostEl, spec, {
      onFailClosed: (reason) => recordRuntimeFailClosed(docId, reason),
    });
    perTabWatermarks.set(docId, {
      docId,
      controller,
      persistFailClosedOnRerender: true,
    });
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
    perTabWatermarks.set(docId, {
      docId,
      controller,
      persistFailClosedOnRerender: false,
    });
  }
}

function mountLokWatermarkForDocument(
  docId: string,
  targetLok?: LokEditorController,
): void {
  destroyPerTabWatermark(docId, false);
  if (
    state.session?.status !== "authenticated" ||
    isDisplayProtectionBlocked()
  ) {
    lokController.purgeLocalOnly("session_inactive");
    return;
  }
  const entry = openTabEntries.get(docId);
  const ctrl =
    targetLok ?? (entry?.kind === "lok" ? entry.controller : null);
  if (!ctrl) {
    return;
  }
  const hostEl = ctrl.getWatermarkHostElement();
  const doc = state.session.open_document_sessions.find(
    (d) => d.document_session_id === docId,
  );
  if (!doc) {
    const controller = attachFailClosedGuard(
      hostEl,
      "This document is no longer open. Display has been blocked.",
    );
    perTabWatermarks.set(docId, {
      docId,
      controller,
      persistFailClosedOnRerender: false,
    });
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
    perTabWatermarks.set(docId, {
      docId,
      controller,
      persistFailClosedOnRerender: true,
    });
    return;
  }

  if (spec) {
    const controller = attachWatermarkOverlay(hostEl, spec, {
      onFailClosed: (reason) => recordRuntimeFailClosed(docId, reason),
    });
    perTabWatermarks.set(docId, {
      docId,
      controller,
      persistFailClosedOnRerender: true,
    });
    if (controller.isFailClosed()) {
      const reason =
        controller.getFailClosedReason() ??
        "Unable to display the required security watermark. The document has been closed.";
      recordRuntimeFailClosed(docId, reason);
      return;
    }
    ctrl.syncWatermarkSpec(docId, spec);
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
    perTabWatermarks.set(docId, {
      docId,
      controller,
      persistFailClosedOnRerender: false,
    });
  }
}

function destroyAllWatermarks(clearMetadata: boolean): void {
  for (const docId of Array.from(perTabWatermarks.keys())) {
    destroyPerTabWatermark(docId, clearMetadata);
  }
  destroyEditorViewportWatermark(clearMetadata);
  for (const entry of openTabEntries.values()) {
    if (entry.kind === "editor") {
      entry.controller.destroyWatermark(clearMetadata);
    }
  }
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
  destroyPerTabWatermark(documentSessionId, true);
  const tabEntry = openTabEntries.get(documentSessionId);
  if (tabEntry?.kind === "editor") {
    tabEntry.controller.wipeForPurge("document_closed");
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

function cleanupClosedTabLocally(documentSessionId: string): void {
  const entry = openTabEntries.get(documentSessionId);
  openTabEntries.delete(documentSessionId);
  inFlightDraftRestores.delete(documentSessionId);
  inFlightDraftDiscards.delete(documentSessionId);
  inFlightConflictResolutions.delete(documentSessionId);
  draftAutosave.unregisterDocument(documentSessionId);
  clearTabRecoveryState(documentSessionId);
  if (draftConflictModal.getActiveDocumentSessionId() === documentSessionId) {
    draftConflictModal.close(false);
  }
  if (
    overwriteConflictModal.getActiveDocumentSessionId() === documentSessionId
  ) {
    overwriteConflictModal.close("tab_closed", false);
  }
  destroyWatermarkForDocument(documentSessionId);
  if (entry) {
    if (entry.kind === "viewer") {
      entry.controller.dispose();
    } else if (entry.kind === "editor") {
      entry.controller.wipeForPurge("document_closed");
      entry.wrapperEl.replaceChildren();
    } else if (entry.kind === "lok") {
      entry.controller.purgeLocalOnly("document_closed");
    } else if (entry.kind === "wiki") {
      entry.controller.purgeLocalOnly("document_closed", false);
    }
  }
  tabWorkspace.removeTabImmediately(documentSessionId);
}

function clearLocalActiveSessionState(
  nextStatus: "locked" | "unauthenticated",
): void {
  clearWorkspaceScopedStaleErrorBanner();
  state.verificationAlertCode = null;
  destroyAllWatermarks(true);
  state.sessionRefreshFailed = false;
  detachInFlightSessionRefresh();
  lastUserActivityMs = 0;
  if (state.session) {
    state.session = {
      ...state.session,
      status: nextStatus,
      totp_verified: false,
      step_up_valid: false,
      vault_unlocked: false,
      access_expires_at: undefined,
      refresh_expires_at: undefined,
      step_up_expires_at: undefined,
      open_document_sessions: [],
    };
  }
}

async function handleWorkspacePurge(
  reason: string,
  preserveWorkspaceId?: string,
): Promise<void> {
  workspaceSwitchGeneration += 1;
  if (preserveWorkspaceId === undefined) {
    clearWorkspaceScopedStaleErrorBanner();
    state.verificationAlertCode = null;
    contextualModal.close();
    shareModal.close(`workspace_purge:${reason}`);
    moveModal.close(`workspace_purge:${reason}`);
    keyRefreshModal.close(`workspace_purge:${reason}`);
    draftConflictModal.close(false);
    overwriteConflictModal.close(`workspace_purge:${reason}`, false);
    editLeaseModal.close(`workspace_purge:${reason}`, false);
    destroyAllWatermarks(true);
    await purgeAllTabsAndExitFocusMode(reason);
    if (state.session) {
      state.session = {
        ...state.session,
        open_document_sessions: [],
      };
    }
    render();
    return;
  }

  clearWorkspaceScopedStaleErrorBanner(preserveWorkspaceId);
  if (
    state.verificationAlertCode !== null &&
    isWorkspaceIntegrityError({
      code: state.verificationAlertCode,
      message: "",
    })
  ) {
    state.verificationAlertCode = null;
  }
  contextualModal.close();
  draftConflictModal.close(false);
  const activeShareWs = shareModal.getActiveWorkspaceId();
  if (activeShareWs !== null && activeShareWs !== preserveWorkspaceId) {
    shareModal.close(`workspace_purge:${reason}`);
  }
  const activeMoveWs = moveModal.getActiveWorkspaceId();
  if (activeMoveWs !== null && activeMoveWs !== preserveWorkspaceId) {
    moveModal.close(`workspace_purge:${reason}`);
  }
  const activeKeyRefreshWs = keyRefreshModal.getActiveWorkspaceId();
  if (
    activeKeyRefreshWs !== null &&
    activeKeyRefreshWs !== preserveWorkspaceId
  ) {
    keyRefreshModal.close(`workspace_purge:${reason}`);
  }
  const activeOverwriteWs = overwriteConflictModal.getActiveWorkspaceId();
  if (
    activeOverwriteWs !== null &&
    activeOverwriteWs !== preserveWorkspaceId
  ) {
    overwriteConflictModal.close(`workspace_purge:${reason}`, false);
  }
  const activeEditLeaseWs = editLeaseModal.getActiveWorkspaceId();
  if (
    activeEditLeaseWs !== null &&
    activeEditLeaseWs !== preserveWorkspaceId
  ) {
    editLeaseModal.close(`workspace_purge:${reason}`, false);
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

  const trackedIds = watermarkCoordinator.getTrackedDocumentIds([
    ...watermarkControllers.keys(),
    ...openTabEntries.keys(),
  ]);
  for (const id of trackedIds) {
    if (!preservedDocIds.has(id)) {
      cleanupClosedTabLocally(id);
    }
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

  render();
}

function syncWatermarkForDocument(
  doc: OpenDocumentSessionDto,
  forceRefresh = false,
): Promise<WatermarkSpecDto | null> {
  return watermarkCoordinator.syncWatermarkForDocument(doc, forceRefresh);
}

async function refreshSnapshot(skipAutoWatermarkSync?: Set<string>): Promise<void> {
  const prevSessionId = state.session?.session_id;
  const [status, session] = await Promise.all([appStatus(), sessionState()]);
  state.status = status; state.session = session;
  if (session.status !== "authenticated" || session.session_id !== prevSessionId) state.sessionRefreshFailed = false;
  if (session.status !== "authenticated") {
    contextualModal.close(); shareModal.close("session_inactive"); moveModal.close("session_inactive"); keyRefreshModal.close("session_inactive");
    devicesSettingsPanel.teardown("session_inactive"); draftConflictModal.close(false); overwriteConflictModal.close("session_inactive", false); editLeaseModal.close("session_inactive", false);
    workspaceBrowser.purgeUiState(session.status === "unauthenticated"); destroyAllWatermarks(true);
    await purgeAllTabsAndExitFocusMode("session_inactive");
  } else {
    if (prevSessionId && session.session_id !== prevSessionId) {
      contextualModal.close(); shareModal.close("session_changed"); moveModal.close("session_changed"); keyRefreshModal.close("session_changed");
      devicesSettingsPanel.teardown("session_changed"); draftConflictModal.close(false); overwriteConflictModal.close("session_changed", false); editLeaseModal.close("session_changed", false);
      draftAutosave.cancelAll("session_changed");
      inFlightDraftRestores.clear();
      inFlightDraftDiscards.clear();
      inFlightConflictResolutions.clear();
      tabRecoveryState.clear();
      tabWorkspace.clearAllRecoveryBanners();
      workspaceBrowser.resetRecoverableDrafts();
      workspaceBrowser.resetEditLeases();
    }
    const activeIds = new Set(
      session.open_document_sessions.map((d) => d.document_session_id),
    );
    for (const tabDocId of Array.from(openTabEntries.keys())) {
      if (!activeIds.has(tabDocId)) {
        cleanupClosedTabLocally(tabDocId);
      }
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
  shareModal.close();
  moveModal.close();
  keyRefreshModal.close("settings_modal");
  contextualModal.close();
  draftConflictModal.close(false);
  overwriteConflictModal.close("settings_modal", false);
  editLeaseModal.close("settings_modal", false);
  if (
    state.settingsModalOpen &&
    state.activeSettingsTab === "devices" &&
    tab !== "devices"
  ) {
    devicesSettingsPanel.teardown("settings_tab_switched", {
      preserveAffectedWorkspaces: true,
    });
  }
  state.activeSettingsTab = tab;
  state.settingsModalOpen = true;
  if (tab === "devices") {
    void devicesSettingsPanel.activate();
  }
  render();
}

function closeSettingsModal(): void {
  if (!state.settingsModalOpen) {
    return;
  }
  if (devicesSettingsPanel.isRevoking() || devicesSettingsPanel.isApproving()) {
    return;
  }
  devicesSettingsPanel.teardown("settings_closed", {
    preserveAffectedWorkspaces: true,
  });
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
    sessionRefreshFailed: state.sessionRefreshFailed,
    activeTree: workspaceBrowser.getActiveTree(),
    workspaceVerificationAlertCode: state.verificationAlertCode,
  });
}

async function handleRefreshSession(
  source: "manual" | "auto",
): Promise<boolean> {
  if (state.session?.status !== "authenticated") {
    return false;
  }
  const expectedSessionId = state.session.session_id;
  if (
    inFlightSessionRefresh !== null &&
    inFlightRefreshSessionId === expectedSessionId
  ) {
    if (source === "auto") {
      return false;
    }
    inFlightRefreshNotifyManual = true;
    if (state.settingsModalOpen) {
      render();
    } else {
      updateAmbientHealthDom();
    }
    return inFlightSessionRefresh;
  }

  state.sessionRefreshInFlight = true;
  inFlightRefreshSessionId = expectedSessionId ?? null;
  inFlightRefreshNotifyManual = source === "manual";
  if (source === "manual") {
    if (state.settingsModalOpen) {
      render();
    } else {
      updateAmbientHealthDom();
    }
  }

  let task: Promise<boolean> | null = null;
  task = (async (): Promise<boolean> => {
    try {
      const updated = await refreshSession();
      if (
        state.session?.status !== "authenticated" ||
        updated.status !== "authenticated" ||
        (expectedSessionId && state.session.session_id !== expectedSessionId) ||
        (expectedSessionId && updated.session_id !== expectedSessionId)
      ) {
        return false;
      }
      state.session = updated;
      state.sessionRefreshFailed = false;
      if (inFlightSessionRefresh === task && inFlightRefreshNotifyManual) {
        showToast("Session extended", "success");
      }
      return true;
    } catch (err) {
      const stillSameSession =
        state.session?.status === "authenticated" &&
        (!expectedSessionId || state.session.session_id === expectedSessionId);
      if (stillSameSession && isDpopDeviceRevokedError(err)) {
        state.sessionRefreshFailed = true;
        setBanner(null, DPOP_DEVICE_REVOKED_ERROR_MESSAGE);
        showToast(DPOP_DEVICE_REVOKED_ERROR_MESSAGE, "error");
        void refreshSnapshot();
        return false;
      }
      if (stillSameSession && isSessionRefreshAuthError(err)) {
        state.sessionRefreshFailed = true;
      }
      if (
        stillSameSession &&
        inFlightSessionRefresh === task &&
        inFlightRefreshNotifyManual
      ) {
        showToast(formatFriendlyAuthError(err, "refresh"), "warning");
      }
      return false;
    } finally {
      if (inFlightSessionRefresh === task) {
        detachInFlightSessionRefresh();
        if (state.settingsModalOpen) {
          render();
        } else {
          updateAmbientHealthDom();
        }
      }
    }
  })();

  inFlightSessionRefresh = task;
  return task;
}

function getUnsavedDocumentFilenames(): string[] {
  for (const docId of openTabEntries.keys()) {
    refreshTabHeaderAndStatus(docId);
  }
  return tabWorkspace.getDirtyTabs().map((tab) => tab.filename);
}

async function handleReauthenticate(): Promise<void> {
  state.settingsModalOpen = false;
  shareModal.close("reauthenticate");
  moveModal.close("reauthenticate");
  keyRefreshModal.close("reauthenticate");
  devicesSettingsPanel.teardown("reauthenticate");
  draftConflictModal.close(false);
  overwriteConflictModal.close("reauthenticate", false);
  editLeaseModal.close("reauthenticate", false);
  const dirtyFilenames = getUnsavedDocumentFilenames();
  if (dirtyFilenames.length > 0) {
    contextualModal.open({
      kind: "reauthenticate_confirm",
      filenames: dirtyFilenames,
      onConfirm: async () => {
        await handleLock();
      },
    });
    return;
  }
  await handleLock();
}

async function handleSelfDeviceRevoked(
  result: RevokeAccountDeviceResponseDto,
): Promise<void> {
  state.settingsModalOpen = false;
  state.authInlineError = null;
  state.sessionRefreshFailed = false;
  detachInFlightSessionRefresh();
  lastUserActivityMs = 0;
  clearAuthSecretInputs();
  jitAuth.cancelActivePrompt("self_device_revoked");
  contextualModal.close();
  shareModal.close("self_device_revoked");
  moveModal.close("self_device_revoked");
  keyRefreshModal.close("self_device_revoked");
  devicesSettingsPanel.teardown("self_device_revoked");
  draftConflictModal.close(false);
  overwriteConflictModal.close("self_device_revoked", false);
  editLeaseModal.close("self_device_revoked", false);
  draftAutosave.cancelAll("self_device_revoked");
  inFlightDraftRestores.clear();
  inFlightDraftDiscards.clear();
  inFlightConflictResolutions.clear();
  tabRecoveryState.clear();
  tabWorkspace.clearAllRecoveryBanners();
  toastManager.clearAll();
  workspaceBrowser.purgeUiState(true);
  clearLocalActiveSessionState("unauthenticated");
  const notice =
    result.affected_stale_workspace_ids.length > 0
      ? "This device was removed from your account and Veil has been locked. Sign in on another active device to refresh workspace encryption keys."
      : "This device was removed from your account and Veil has been locked. Sign in on an active device to continue.";
  setBanner(notice, null);
  const tabPurgePromise = purgeAllTabsAndExitFocusMode("self_device_revoked");
  render();
  await tabPurgePromise;
  await refreshSnapshot();
}

function startSessionHealthTimer(): void {
  if (sessionHealthTimerId !== null) {
    return;
  }
  sessionHealthTimerId = setInterval(() => {
    if (state.session?.status !== "authenticated") {
      return;
    }
    if (
      shouldAttemptSilentSessionRefresh({
        session: state.session,
        nowMs: Date.now(),
        lastUserActivityMs,
        refreshInFlight: state.sessionRefreshInFlight,
        sessionRefreshFailed: state.sessionRefreshFailed,
      })
    ) {
      void handleRefreshSession("auto");
      return;
    }
    updateAmbientHealthDom();
  }, SESSION_AUTO_REFRESH_INTERVAL_MS);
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
    banner.setAttribute("data-alert-id", alert.id);
    if (alert.isDisplayProtectionBlocked) {
      banner.setAttribute("data-veil-display-protection-banner", "blocked");
    }

    const left = el("div", "hub-alert-body");
    left.appendChild(createNavIcon("alert", "hub-alert-icon"));
    left.appendChild(el("span", "hub-alert-text", alert.message));
    banner.appendChild(left);

    if (alert.actionLabel && alert.actionKind) {
      const actionKind = alert.actionKind;
      const isRefreshingThis =
        actionKind === "refresh_session" && state.sessionRefreshInFlight;
      const actionBtn = el(
        "button",
        "btn btn-secondary btn-sm",
        isRefreshingThis ? "Extending…" : alert.actionLabel,
      );
      actionBtn.type = "button";
      actionBtn.disabled = state.busy || isRefreshingThis;
      actionBtn.setAttribute("data-alert-action", actionKind);
      actionBtn.addEventListener("click", () => {
        if (actionKind === "reverify_display") {
          void handleVerifyDisplayProtection();
        } else if (actionKind === "open_settings") {
          openSettingsModal("security");
        } else if (actionKind === "open_devices_settings") {
          openSettingsModal("devices");
        } else if (actionKind === "view_conflicts") {
          workspaceBrowser.setConflictsOnly(true);
        } else if (actionKind === "refresh_workspace_keys") {
          openWorkspaceKeyRefreshModalFromActiveTree();
        } else if (actionKind === "refresh_session") {
          void handleRefreshSession("manual");
        } else if (actionKind === "reauthenticate") {
          void handleReauthenticate();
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
      setBanner(null, state.error, {
        actionKind: state.errorActionKind ?? undefined,
        workspaceId: state.errorWorkspaceId ?? undefined,
      });
      updateAmbientHealthDom();
    });
    banner.appendChild(dismiss);
    host.appendChild(banner);
  }

  if (state.error) {
    const banner = el("div", "hub-alert hub-alert-error");
    banner.setAttribute("role", "alert");
    banner.appendChild(el("span", "hub-alert-text", state.error));
    if (
      state.errorActionKind === "refresh_workspace_keys" &&
      state.errorWorkspaceId &&
      canRotateWorkspaceKeysById(state.errorWorkspaceId)
    ) {
      const targetWsId = state.errorWorkspaceId;
      const refreshKeysBtn = el(
        "button",
        "btn btn-secondary btn-sm",
        "Refresh Workspace Keys",
      );
      refreshKeysBtn.type = "button";
      refreshKeysBtn.disabled = state.busy;
      refreshKeysBtn.setAttribute("data-error-action", "refresh_workspace_keys");
      refreshKeysBtn.addEventListener("click", () => {
        openWorkspaceKeyRefreshModalById(targetWsId);
      });
      banner.appendChild(refreshKeysBtn);
    }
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
    placeholder.selected = true;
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
    wsSelect.appendChild(opt);
    seenIds.add(ws.workspace_id);
  }

  if (activeTree) {
    const switchOther = el("option", undefined, "Switch workspace…");
    switchOther.value = "__switch__";
    wsSelect.appendChild(switchOther);
    wsSelect.value = activeTree.workspace_id;
  } else {
    wsSelect.value = "";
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
  closeBtn.disabled =
    devicesSettingsPanel.isRevoking() || devicesSettingsPanel.isApproving();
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
    tabBtn.disabled =
      !active &&
      state.activeSettingsTab === "devices" &&
      (devicesSettingsPanel.isRevoking() || devicesSettingsPanel.isApproving());
    tabBtn.setAttribute("role", "tab");
    tabBtn.setAttribute("aria-selected", String(active));
    tabBtn.setAttribute("data-settings-tab", tab.id);
    tabBtn.addEventListener("click", () => {
      if (
        state.activeSettingsTab === "devices" &&
        tab.id !== "devices" &&
        (devicesSettingsPanel.isRevoking() || devicesSettingsPanel.isApproving())
      ) {
        return;
      }
      switchSettingsModalTab(tab.id, {
        getCurrentTab: () => state.activeSettingsTab,
        setCurrentTab: (next) => {
          const prev = state.activeSettingsTab;
          if (prev === "devices" && next !== "devices") {
            devicesSettingsPanel.teardown("settings_tab_switched", {
              preserveAffectedWorkspaces: true,
            });
          }
          state.activeSettingsTab = next;
          if (next === "devices") {
            void devicesSettingsPanel.activate();
          }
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
      const nowMs = Date.now();
      const sessionSection = el("div", "hub-modal-section");
      sessionSection.setAttribute("data-settings-session-section", "true");
      sessionSection.appendChild(el("h3", "hub-modal-subtitle", "Session"));
      sessionSection.appendChild(
        el(
          "p",
          "section-meta",
          formatSessionStatusSummary(
            state.session,
            nowMs,
            state.sessionRefreshFailed,
          ),
        ),
      );
      const sessionActions = el("div", "hub-modal-actions-row");
      if (canRefreshSession(state.session, nowMs, state.sessionRefreshFailed)) {
        const extendBtn = el(
          "button",
          "btn btn-secondary btn-sm",
          state.sessionRefreshInFlight ? "Extending…" : "Extend Session",
        );
        extendBtn.type = "button";
        extendBtn.disabled = state.busy || state.sessionRefreshInFlight;
        extendBtn.setAttribute("data-settings-extend-session", "true");
        extendBtn.addEventListener("click", () => {
          void handleRefreshSession("manual");
        });
        sessionActions.appendChild(extendBtn);
      } else {
        const reauthBtn = el(
          "button",
          "btn btn-secondary btn-sm",
          "Sign In Again",
        );
        reauthBtn.type = "button";
        reauthBtn.disabled = state.busy;
        reauthBtn.setAttribute("data-settings-reauthenticate", "true");
        reauthBtn.addEventListener("click", () => {
          void handleReauthenticate();
        });
        sessionActions.appendChild(reauthBtn);
      }
      sessionSection.appendChild(sessionActions);
      body.appendChild(sessionSection);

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

    if (sess?.status === "authenticated") {
      body.appendChild(devicesSettingsPanel.renderPanel());
    }

    if (
      sess &&
      (sess.status === "authenticated" || sess.status === "pending_totp")
    ) {
      const signOutRow = el("div", "hub-modal-actions-row");
      const logoutBtn = el("button", "btn btn-danger", "Sign Out");
      logoutBtn.type = "button";
      logoutBtn.disabled =
        state.busy ||
        devicesSettingsPanel.isRevoking() ||
        devicesSettingsPanel.isApproving();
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

async function openDocumentInEditor(
  doc: OpenDocumentSessionDto,
  options?: { openToSide?: boolean; expectedTeardownGen?: number },
): Promise<void> {
  const openTeardownGen =
    options?.expectedTeardownGen ?? globalTeardownGeneration;
  if (isDisplayProtectionBlocked()) {
    setBanner(null, getDisplayProtectionBlockedMessage());
    render();
    return;
  }
  const docId = doc.document_session_id;
  if (tabWorkspace.getTab(docId)) {
    if (options?.openToSide) {
      tabWorkspace.openTabToSide(docId);
    } else {
      tabWorkspace.activateTab(docId);
    }
    return;
  }
  const ctrl = new EditorViewportController(createPerTabEditorControllerOptions());
  const wrapperEl = el("div", "editor-tab-wrapper");
  const entry: Extract<OpenDocumentTabEntry, { kind: "editor" }> = {
    kind: "editor",
    docId,
    controller: ctrl,
    wrapperEl,
    paneEl: wrapperEl,
  };
  const isTamperLocked = watermarkCoordinator.isTamperLocked(docId);
  const isReadOnly = doc.access_mode !== "editable";
  await ctrl.openInEmbeddedEditor(docId, state.session?.session_id, () => {
    if (
      openTabEntries.get(entry.docId) === entry &&
      isDocumentEligibleForTabRegistration(entry.docId, openTeardownGen)
    ) {
      renderEditorTabWrapper(entry);
    }
  }, {
    readOnly: isReadOnly,
    watermarkRequired: doc.watermark_required,
    isTamperLocked,
    tamperReason: watermarkCoordinator.getTamperLockedReason(docId),
    onWatermarkSpecLoaded: (loadedSpec) => {
      if (isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
        watermarkCoordinator.setVerifiedSpec(docId, loadedSpec);
      }
    },
    onWatermarkError: (failedDocId, errorMessage) => {
      watermarkCoordinator.setError(failedDocId, errorMessage);
    },
    onWatermarkFailClosed: (lockedDocId, reason) => {
      recordRuntimeFailClosed(lockedDocId, reason);
    },
    onDirtyChanged: (dirtyDocId, dirty) => {
      recordUserActivity();
      tabWorkspace.updateTabMeta(dirtyDocId, { dirty });
    },
    onContentEdited: (editedDocId) => {
      recordUserActivity();
      draftAutosave.notifyContentEdited(editedDocId);
    },
  });
  if (!isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
    if (!openTabEntries.has(docId)) {
      disposeDuplicateTabEntryAndRustSession(entry);
    } else {
      disposeLocalTabEntryOnly(entry);
    }
    return;
  }
  const regResult = registerDocumentTab(doc, entry, {
    openToSide: options?.openToSide,
    expectedTeardownGen: openTeardownGen,
    openedReadOnly: isReadOnly,
  });
  if (regResult !== "created") {
    return;
  }
  renderEditorTabWrapper(entry);
}

async function focusOrMountExistingSession(
  doc: OpenDocumentSessionDto,
): Promise<void> {
  const docId = doc.document_session_id;
  if (tabWorkspace.getTab(docId)) {
    tabWorkspace.activateTab(docId);
    return;
  }
  if (isSupportedMarkdownDocument(doc.original_filename, doc.mime_hint)) {
    await handleOpenInMarkdownWiki(doc);
    return;
  }
  if (
    isOfficeLokFilename(doc.original_filename) &&
    state.lokRuntime?.available
  ) {
    await handleOpenExistingInLok(doc);
    return;
  }
  if (isEditableDocumentFilename(doc.original_filename)) {
    await openDocumentInEditor(doc);
    return;
  }
  if (isSupportedViewOnlyDocument(doc.original_filename, doc.mime_hint)) {
    await handleOpenInSecureViewer(docId);
  }
}

function isWorkspaceUnlocked(): boolean {
  return resolveAuthWizardView(state.session) === null;
}

function populateModalHost(modalHost: HTMLElement): void {
  modalHost.replaceChildren();
  const workspaceUnlocked = isWorkspaceUnlocked();
  const showWorkspaceShell = shouldRenderWorkspaceShell(
    state.session,
    jitAuth.getActivePromptKind(),
  );
  const jitModal = showWorkspaceShell ? jitAuth.renderActiveModal() : null;
  if (jitModal) {
    modalHost.appendChild(jitModal);
    return;
  }
  const dirtyModal = workspaceUnlocked
    ? tabWorkspace.renderDirtyCloseModal()
    : null;
  if (dirtyModal) {
    modalHost.appendChild(dirtyModal);
    return;
  }
  const conflictModal = workspaceUnlocked
    ? draftConflictModal.renderModal()
    : null;
  if (conflictModal) {
    modalHost.appendChild(conflictModal);
    return;
  }
  const activeOverwriteConflictModal = workspaceUnlocked
    ? overwriteConflictModal.renderModal()
    : null;
  if (activeOverwriteConflictModal) {
    modalHost.appendChild(activeOverwriteConflictModal);
    return;
  }
  const activeEditLeaseModal = workspaceUnlocked
    ? editLeaseModal.renderModal()
    : null;
  if (activeEditLeaseModal) {
    modalHost.appendChild(activeEditLeaseModal);
    return;
  }
  const crudModal = workspaceUnlocked ? contextualModal.renderModal() : null;
  if (crudModal) {
    modalHost.appendChild(crudModal);
    return;
  }
  const activeShareModal = workspaceUnlocked ? shareModal.renderModal() : null;
  if (activeShareModal) {
    modalHost.appendChild(activeShareModal);
    return;
  }
  const activeMoveModal = workspaceUnlocked ? moveModal.renderModal() : null;
  if (activeMoveModal) {
    modalHost.appendChild(activeMoveModal);
    return;
  }
  const activeKeyRefreshModal = workspaceUnlocked
    ? keyRefreshModal.renderModal()
    : null;
  if (activeKeyRefreshModal) {
    modalHost.appendChild(activeKeyRefreshModal);
    return;
  }
  if (state.settingsModalOpen) {
    modalHost.appendChild(renderSettingsModal());
  }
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

    const health = computeProtectionHealth();
    const showWorkspaceShell = shouldRenderWorkspaceShell(
      state.session,
      jitAuth.getActivePromptKind(),
    );

    if (!showWorkspaceShell) {
      persistentWorkspaceShell = null;
      root.replaceChildren();
      activeAuthWizardRefs = null;
      activeAlertHostEl = null;
      activeProtectedPillEl = null;
      destroyAllWatermarks(false);
      root.appendChild(renderAuthShell(health));

      const modalHost = el("div", "hub-modal-host");
      modalHost.id = "veil-modal-host";
      populateModalHost(modalHost);
      root.appendChild(modalHost);

      const toastHost = el("div", "hub-toast-host");
      toastHost.id = "veil-toast-host";
      root.appendChild(toastHost);
      toastManager.attachHost(toastHost);
      return;
    }

    activeAuthWizardRefs = null;

    // Mount the persistent authenticated shell skeleton ONCE per unlocked session
    // so routine renders and tab switches NEVER detach `#veil-doc-workspace-pane`.
    if (
      !persistentWorkspaceShell ||
      persistentWorkspaceShell.shellEl.parentElement !== root
    ) {
      root.replaceChildren();
      const shell = el("div", "hub-shell tabbed-shell");
      shell.id = "veil-app-shell";

      const tabBarHost = el("div", "veil-tab-bar-host");
      tabBarHost.id = "veil-tab-bar-host";
      shell.appendChild(tabBarHost);

      const stage = el("div", "veil-workspace-stage");
      const filesPane = el("div", "veil-files-hub-pane");
      filesPane.id = "veil-files-hub-pane";
      stage.appendChild(filesPane);

      if (!persistentDocStageEl) {
        persistentDocStageEl = el("div", "veil-doc-workspace-pane");
        persistentDocStageEl.id = "veil-doc-workspace-pane";
      }
      stage.appendChild(persistentDocStageEl);
      shell.appendChild(stage);

      const modalHost = el("div", "hub-modal-host");
      modalHost.id = "veil-modal-host";
      const toastHost = el("div", "hub-toast-host");
      toastHost.id = "veil-toast-host";

      root.appendChild(shell);
      root.appendChild(modalHost);
      root.appendChild(toastHost);
      toastManager.attachHost(toastHost);

      persistentWorkspaceShell = {
        shellEl: shell,
        tabBarHostEl: tabBarHost,
        stageEl: stage,
        filesPaneEl: filesPane,
        docStageEl: persistentDocStageEl,
        modalHostEl: modalHost,
        toastHostEl: toastHost,
      };
    }

    // Update unlocked sub-slots in place without detaching `#veil-doc-workspace-pane`.
    persistentWorkspaceShell.shellEl.classList.toggle(
      "veil-focus-mode",
      tabWorkspace.isFocusMode(),
    );
    persistentWorkspaceShell.tabBarHostEl.replaceChildren(
      tabWorkspace.renderTabBar(),
    );

    const filesActive = tabWorkspace.isFilesTabActive();
    persistentWorkspaceShell.filesPaneEl.classList.toggle(
      "tab-view-hidden",
      !filesActive,
    );
    if (
      filesActive ||
      persistentWorkspaceShell.filesPaneEl.childElementCount === 0
    ) {
      const main = el("main", "hub-main");
      const alertHost = el("div", "hub-alert-host");
      activeAlertHostEl = alertHost;
      populateAlertHost(alertHost, health);
      main.appendChild(alertHost);
      main.appendChild(workspaceBrowser.renderHubWorkspace());
      persistentWorkspaceShell.filesPaneEl.replaceChildren(
        renderSidebar(health),
        main,
      );
    } else {
      updateAmbientHealthDom();
    }

    persistentWorkspaceShell.docStageEl.classList.toggle(
      "tab-view-hidden",
      filesActive,
    );
    tabWorkspace.syncDocumentStageDom(persistentWorkspaceShell.docStageEl);

    populateModalHost(persistentWorkspaceShell.modalHostEl);

    // Refresh watermarks on all currently visible document tab panes without
    // tearing down live overlays or destroying sibling tabs.
    for (const visibleId of tabWorkspace.getVisibleDocumentTabIds()) {
      const entry = openTabEntries.get(visibleId);
      if (!entry) {
        continue;
      }
      const existingWm = perTabWatermarks.get(visibleId);
      if (existingWm) {
        existingWm.controller.refresh();
      } else if (entry.kind === "viewer") {
        mountPerTabWatermarkForHost(
          visibleId,
          entry.controller.getWatermarkHostElement(),
        );
      } else if (entry.kind === "wiki") {
        mountWikiWatermarkForDocument(visibleId, entry.controller);
      } else if (entry.kind === "lok") {
        mountLokWatermarkForDocument(visibleId, entry.controller);
      } else if (entry.kind === "editor") {
        entry.controller.refreshWatermark();
      }
    }
    if (
      hadLokCanvasFocus &&
      persistentWorkspaceShell.modalHostEl.childElementCount === 0
    ) {
      lokController.focusCanvas();
    }
    mountEditorViewportWatermark();
  } finally {
    isRendering = prevRendering;
  }
}

async function runAction(fn: () => Promise<void>): Promise<void> {
  state.busy = true;
  render();
  let shouldRefreshSession = false;
  try {
    await fn();
  } catch (err) {
    if (!isJitAuthCancelledError(err)) {
      if (isWorkspaceIntegrityError(err) || isIdentityVerificationError(err)) {
        state.verificationAlertCode = parseIpcError(err)?.code ?? null;
      }
      if (isWorkspaceKeysStaleError(err)) {
        const activeTree = workspaceBrowser.getActiveTree();
        setWorkspaceKeysStaleBanner(
          activeTree?.workspace_id,
          activeTree?.caller_can_rotate_wkek === true,
        );
      } else {
        setBanner(null, formatIpcError(err));
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        if (isDpopDeviceRevokedError(err)) {
          setBanner(null, DPOP_DEVICE_REVOKED_ERROR_MESSAGE);
        }
        shouldRefreshSession = true;
      }
    }
  } finally {
    state.busy = false;
    render();
  }
  if (shouldRefreshSession) {
    await refreshSnapshot();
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
    shareModal.close();
    moveModal.close();
    keyRefreshModal.close("login");
    overwriteConflictModal.close("login", false);
    editLeaseModal.close("login", false);
    devicesSettingsPanel.teardown("login");
    workspaceBrowser.purgeUiState(true);
    clearLocalActiveSessionState(priorStatus);
    const tabPurgePromise = purgeAllTabsAndExitFocusMode("login");
    render();
    await tabPurgePromise;
    await stopWorkspaceSyncWatch().catch(() => false);

    const sess = await login({ email, password });
    state.session = sess;
    if (sess.username) {
      state.lastEmail = sess.username;
    }
    state.status = await appStatus();
    state.authInlineError = null;
    if (sess.status === "authenticated") {
      state.sessionRefreshFailed = false;
      recordUserActivity();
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
    if (sess.status === "authenticated") {
      state.sessionRefreshFailed = false;
      recordUserActivity();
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
      recordUserActivity();
      await workspaceBrowser.refreshDiscoveredWorkspaces();
      showToast("Vault unlocked", "success");
      const discovered = workspaceBrowser.getDiscoveredWorkspaces();
      const firstWs = discovered[0];
      const selectedWs = workspaceBrowser.getSelectedWorkspaceInput().trim();
      if (
        discovered.length === 1 &&
        firstWs &&
        (!selectedWs || selectedWs === firstWs.workspace_id) &&
        !isDisplayProtectionBlocked()
      ) {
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
    shareModal.close();
    moveModal.close();
    keyRefreshModal.close("lock_session");
    overwriteConflictModal.close("lock_session", false);
    editLeaseModal.close("lock_session", false);
    devicesSettingsPanel.teardown("lock_session");
    toastManager.clearAll();
    workspaceBrowser.purgeUiState(true);
    clearLocalActiveSessionState("locked");
    const tabPurgePromise = purgeAllTabsAndExitFocusMode("lock_session");
    render();
    await tabPurgePromise;
    await lockSession();
    await refreshSnapshot();
    showToast("Veil locked", "info");
  });
}

async function handleLogout(): Promise<void> {
  await runAction(async () => {
    state.settingsModalOpen = false; state.authInlineError = null;
    clearAuthSecretInputs(); jitAuth.cancelActivePrompt("logout");
    contextualModal.close(); shareModal.close(); moveModal.close();
    keyRefreshModal.close("logout");
    overwriteConflictModal.close("logout", false); editLeaseModal.close("logout", false);
    devicesSettingsPanel.teardown("logout");
    toastManager.clearAll();
    workspaceBrowser.purgeUiState(true);
    clearLocalActiveSessionState("unauthenticated");
    const tabPurgePromise = purgeAllTabsAndExitFocusMode("logout");
    render();
    await tabPurgePromise;
    const result = await logout();
    await refreshSnapshot();
    const feedback = formatLogoutFeedback(result);
    setBanner(feedback.bannerNotice, null);
    showToast(feedback.toastMessage, feedback.toastTone);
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
  options?: { openToSide?: boolean; expectedTeardownGen?: number },
): Promise<boolean> {
  const openTeardownGen =
    options?.expectedTeardownGen ?? globalTeardownGeneration;
  const docId = doc.document_session_id;
  if (tabWorkspace.getTab(docId)) {
    if (options?.openToSide) {
      tabWorkspace.openTabToSide(docId);
    } else {
      tabWorkspace.activateTab(docId);
    }
    return true;
  }
  const buffer = await editorOpenSession({
    document_session_id: docId,
  });
  if (
    !isDocumentEligibleForTabRegistration(docId, openTeardownGen) ||
    !isWikiDocumentStillEligibleForDisplay(doc)
  ) {
    handleIneligibleWikiDocument(docId);
    return false;
  }
  const ctrl = createPerTabWikiController(docId);
  const entry: Extract<OpenDocumentTabEntry, { kind: "wiki" }> = {
    kind: "wiki",
    docId,
    controller: ctrl,
    paneEl: ctrl.getElement(),
  };
  const regResult = registerDocumentTab(doc, entry, {
    openToSide: options?.openToSide,
    expectedTeardownGen: openTeardownGen,
  });
  if (regResult === "ineligible") {
    return false;
  }
  if (regResult === "duplicate_focused") {
    return true;
  }
  ctrl.openEditableBuffer(
    {
      document: doc,
      buffer,
      watermark_spec: watermarkCoordinator.getSpec(docId),
    },
    workspaceBrowser.getActiveTree(),
    state.session?.session_id,
  );
  refreshTabHeaderAndStatus(docId);
  return true;
}

async function handleOpenDocument(
  workspaceId: string,
  resourceId: string,
  deviceId: string | undefined,
  passphrase?: string,
  hint?: {
    effectivePermission: EffectivePermission;
    filename: string;
    virtualPath?: string;
    openToSide?: boolean;
    leasePosture?: "read_only" | "edit_anyway" | "acquire_direct";
    editLeaseHolderLabel?: string;
  },
): Promise<boolean> {
  const openTeardownGen = globalTeardownGeneration;
  const openWorkspaceSwitchGen = workspaceSwitchGeneration;
  // Multi-tab deduplication: re-opening an already-open document focuses its existing tab.
  const existingTab = tabWorkspace.findTabByResource(workspaceId, resourceId);
  if (existingTab) {
    if (hint?.openToSide) {
      tabWorkspace.openTabToSide(existingTab.tabId);
    } else {
      tabWorkspace.activateTab(existingTab.tabId);
    }
    return true;
  }

  // In-flight deduplication: prevent rapid double-click / double-open races from
  // spawning duplicate Rust document sessions or sandboxed LOK worker processes.
  const inFlightKey = `${workspaceId}\0${resourceId}`;
  const existingInFlight = inFlightDocumentOpens.get(inFlightKey);
  if (existingInFlight) {
    const ok = await existingInFlight;
    if (
      ok &&
      openTeardownGen === globalTeardownGeneration &&
      openWorkspaceSwitchGen === workspaceSwitchGeneration &&
      isWorkspaceUnlocked() &&
      !isDisplayProtectionBlocked()
    ) {
      const openedTab = tabWorkspace.findTabByResource(workspaceId, resourceId);
      if (openedTab) {
        if (hint?.openToSide) {
          tabWorkspace.openTabToSide(openedTab.tabId);
        } else {
          tabWorkspace.activateTab(openedTab.tabId);
        }
      }
      return true;
    }
    return false;
  }

  let openedSuccessfully = false;
  let preAcquiredSelfLease = false;
  let preAcquiredSessionId: string | undefined;
  const pendingConflict: {
    lease: DocumentEditLeaseDto | null;
    sessionId: string | undefined;
  } = {
    lease: null,
    sessionId: undefined,
  };
  const openReadOnly = hint?.leasePosture === "read_only";
  const skipEditLease =
    hint?.leasePosture === "edit_anyway" || openReadOnly;
  const openPromise = (async (): Promise<boolean> => {
  const openContext = hint?.filename
    ? `open ‘${hint.filename}’`
    : "open this document";
  try {
  await runAction(async () => {
    if (isDisplayProtectionBlocked()) {
      setBanner(null, getDisplayProtectionBlockedMessage());
      return;
    }

    const isEditableTarget =
      hint?.effectivePermission === "edit" &&
      (isMarkdownFilename(hint.filename) ||
        isOfficeLokFilename(hint.filename) ||
        isEditableDocumentFilename(hint.filename));

    if (isEditableTarget && hint && hint.leasePosture === undefined) {
      const preOpenSessionId = state.session?.session_id;
      let preOpenLease: DocumentEditLeaseDto | null = null;
      try {
        preOpenLease = await runWithJitAuth(
          {
            actionContext: openContext,
            requiresVault: true,
            deviceId,
          },
          () =>
            acquireDocumentEditLease({
              workspace_id: workspaceId,
              resource_id: resourceId,
              ...(preOpenSessionId !== undefined
                ? { expected_session_id: preOpenSessionId }
                : {}),
            }),
        );
      } catch (leaseErr) {
        if (
          isJitAuthCancelledError(leaseErr) ||
          isSessionEndedError(leaseErr) ||
          isDpopDeviceRevokedError(leaseErr)
        ) {
          throw leaseErr;
        }
        // Advisory lease check degrades gracefully if the server lease endpoint
        // is temporarily unavailable; never block opening a document.
        preOpenLease = null;
      }

      const activeWorkspaceId = workspaceBrowser.getActiveWorkspaceId();
      const postCheckValid =
        openTeardownGen === globalTeardownGeneration &&
        openWorkspaceSwitchGen === workspaceSwitchGeneration &&
        (activeWorkspaceId === null || activeWorkspaceId === workspaceId) &&
        !isDisplayProtectionBlocked() &&
        state.session?.status === "authenticated" &&
        (preOpenSessionId === undefined ||
          state.session.session_id === preOpenSessionId);
      if (!postCheckValid) {
        if (
          preOpenLease?.acquired &&
          preOpenLease.is_self &&
          state.session?.status === "authenticated" &&
          (preOpenSessionId === undefined ||
            state.session.session_id === preOpenSessionId)
        ) {
          void releaseDocumentEditLease({
            workspace_id: workspaceId,
            resource_id: resourceId,
            force: false,
            ...(preOpenSessionId !== undefined
              ? { expected_session_id: preOpenSessionId }
              : {}),
          }).catch(() => {});
        }
        return;
      }

      if (preOpenLease && !preOpenLease.acquired && !preOpenLease.is_self) {
        pendingConflict.lease = preOpenLease;
        pendingConflict.sessionId = preOpenSessionId;
        void workspaceBrowser.refreshEditLeases();
        return;
      }

      if (preOpenLease?.acquired && preOpenLease.is_self) {
        preAcquiredSelfLease = true;
        preAcquiredSessionId = state.session?.session_id;
      }
    }

    // Route Editable `.md`/`.markdown` into a dedicated Markdown Wiki tab via
    // #37 `editor_io_open_document` with `close_previous_editor_sessions: false`.
    if (
      hint?.effectivePermission === "edit" &&
      isMarkdownFilename(hint.filename) &&
      !openReadOnly
    ) {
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
            close_previous_editor_sessions: false,
            ...(skipEditLease ? { skip_edit_lease: true } : {}),
          }),
      );
      const doc = opened.document;
      const docId = doc.document_session_id;
      await refreshSnapshot(new Set([docId]));
      if (!isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
        if (!openTabEntries.has(docId)) {
          destroyWatermarkForDocument(docId);
          void editorIoCloseDocument({
            document_session_id: docId,
            close_document_session: true,
          })
            .catch(() => closeDocumentSession({ document_session_id: docId }))
            .catch(() => {});
        }
        return;
      }
      if (opened.watermark_spec) {
        watermarkCoordinator.setVerifiedSpec(docId, opened.watermark_spec);
      }
      const wmGate = await watermarkCoordinator.ensureMandatoryWatermarkReady(doc);
      if (!wmGate.ok) {
        try {
          await editorIoCloseDocument({
            document_session_id: docId,
            close_document_session: true,
          });
        } catch {
          // Best-effort close on watermark gate failure.
        }
        destroyWatermarkForDocument(docId);
        await refreshSnapshot();
        setBanner(null, wmGate.reason);
        return;
      }
      if (
        !isDocumentEligibleForTabRegistration(docId, openTeardownGen) ||
        !isWikiDocumentStillEligibleForDisplay(doc)
      ) {
        if (!openTabEntries.has(docId)) {
          void editorIoCloseDocument({
            document_session_id: docId,
            close_document_session: true,
          })
            .catch(() => closeDocumentSession({ document_session_id: docId }))
            .catch(() => {});
        }
        handleIneligibleWikiDocument(docId);
        return;
      }
      const ctrl = createPerTabWikiController(docId);
      const entry: Extract<OpenDocumentTabEntry, { kind: "wiki" }> = {
        kind: "wiki",
        docId,
        controller: ctrl,
        paneEl: ctrl.getElement(),
      };
      const regResult = registerDocumentTab(doc, entry, {
        openToSide: hint.openToSide,
        expectedTeardownGen: openTeardownGen,
        editLeasePresence: resolveEditLeasePresenceForOpenedDoc(doc, hint),
      });
      if (regResult === "ineligible") {
        return;
      }
      if (regResult === "duplicate_focused") {
        openedSuccessfully = true;
        return;
      }
      ctrl.openEditableBuffer(
        opened,
        workspaceBrowser.getActiveTree(),
        state.session?.session_id,
      );
      refreshTabHeaderAndStatus(docId);
      openedSuccessfully = true;
      void workspaceBrowser.refreshEditLeases();
      return;
    }

    // Route Editable `.docx`/`.xlsx`/`.pptx` into a dedicated sandboxed LibreOfficeKit
    // WYSIWYG tab when LibreOffice is installed (`close_previous_sessions: false`).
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
          {
            openToSide: hint.openToSide,
            expectedTeardownGen: openTeardownGen,
            readOnly: openReadOnly,
            skipEditLease,
            leasePosture: hint.leasePosture,
            editLeaseHolderLabel: hint.editLeaseHolderLabel,
          },
        );
        if (openedSuccessfully && !openReadOnly) {
          void workspaceBrowser.refreshEditLeases();
        }
        return;
      }
      if (lokStatus) {
        showToast(
          "Full document editor is unavailable — opening in the basic editor.",
          "info",
        );
      }
    }

    // Route other editable documents into a dedicated EditorViewportController tab
    // via #37 `editor_io_open_document` (`close_previous_editor_sessions: false`)
    // without touching sibling view-only or editable tabs' watermarks.
    if (
      hint?.effectivePermission === "edit" &&
      isEditableDocumentFilename(hint.filename) &&
      !(openReadOnly && isMarkdownFilename(hint.filename))
    ) {
      const tabEditor = new EditorViewportController(createPerTabEditorControllerOptions());
      const wrapperEl = el("div", "editor-tab-wrapper");
      const placeholderEntry: Extract<OpenDocumentTabEntry, { kind: "editor" }> = {
        kind: "editor",
        docId: "",
        controller: tabEditor,
        wrapperEl,
        paneEl: wrapperEl,
      };
      const opened = await runWithJitAuth(
        {
          actionContext: openContext,
          requiresVault: passphrase === undefined,
          deviceId,
        },
        () =>
          tabEditor.openEditableDocumentViaMemoryPipe(
            {
              workspace_id: workspaceId,
              resource_id: resourceId,
              device_id: deviceId,
              ...(passphrase !== undefined ? { passphrase } : {}),
              expected_session_id: state.session?.session_id,
              close_previous_editor_sessions: false,
              ...(openReadOnly ? { read_only: true } : {}),
              ...(skipEditLease ? { skip_edit_lease: true } : {}),
            },
            () => {
              if (
                placeholderEntry.docId &&
                openTabEntries.get(placeholderEntry.docId) === placeholderEntry &&
                isDocumentEligibleForTabRegistration(
                  placeholderEntry.docId,
                  openTeardownGen,
                )
              ) {
                renderEditorTabWrapper(placeholderEntry);
              }
            },
            {
              readOnly: openReadOnly,
              watermarkRequired: true,
              onWatermarkSpecLoaded: (loadedSpec) => {
                if (
                  openTeardownGen === globalTeardownGeneration &&
                  isWorkspaceUnlocked() &&
                  !isDisplayProtectionBlocked()
                ) {
                  watermarkCoordinator.setVerifiedSpec(
                    loadedSpec.document_session_id,
                    loadedSpec,
                  );
                }
              },
              onWatermarkError: (failedDocId, errorMessage) => {
                watermarkCoordinator.setError(failedDocId, errorMessage);
              },
              onWatermarkFailClosed: (lockedDocId, reason) => {
                recordRuntimeFailClosed(lockedDocId, reason);
              },
              onDirtyChanged: (dirtyDocId, dirty) => {
                recordUserActivity();
                tabWorkspace.updateTabMeta(dirtyDocId, { dirty });
              },
              onContentEdited: (editedDocId) => {
                recordUserActivity();
                draftAutosave.notifyContentEdited(editedDocId);
              },
            },
          ),
      );
      if (!opened) {
        tabEditor.wipeForPurge("open_aborted");
        wrapperEl.replaceChildren();
        return;
      }
      const doc = opened.document;
      const docId = doc.document_session_id;
      placeholderEntry.docId = docId;
      await refreshSnapshot(new Set([docId]));
      if (!isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
        if (!openTabEntries.has(docId)) {
          disposeDuplicateTabEntryAndRustSession(placeholderEntry);
        } else {
          disposeLocalTabEntryOnly(placeholderEntry);
        }
        return;
      }
      if (tabEditor.getActiveDocumentId() === docId) {
        const ro = openReadOnly || doc.access_mode !== "editable";
        const presence = resolveEditLeasePresenceForOpenedDoc(doc, hint);
        const regResult = registerDocumentTab(doc, placeholderEntry, {
          openToSide: hint.openToSide,
          expectedTeardownGen: openTeardownGen,
          openedReadOnly: ro,
          editLeasePresence: presence,
        });
        if (regResult === "ineligible") {
          return;
        }
        if (regResult === "duplicate_focused") {
          openedSuccessfully = true;
          return;
        }
        renderEditorTabWrapper(placeholderEntry);
        openedSuccessfully = true;
        if (!openReadOnly) {
          void workspaceBrowser.refreshEditLeases();
        }
      } else if (tabEditor.getBlockedDocumentId() === docId) {
        tabEditor.wipeForPurge("watermark_blocked");
        wrapperEl.replaceChildren();
        setBanner(
          null,
          `Opened "${doc.virtual_path}", but editing is blocked until watermark verification completes.`,
        );
      }
      return;
    }

    const isKnownNonEditableHintFilename =
      hint?.filename !== undefined &&
      hint.filename !== "Document" &&
      !isMarkdownFilename(hint.filename) &&
      !isOfficeLokFilename(hint.filename) &&
      !isEditableDocumentFilename(hint.filename);
    const skipOpenSessionLease =
      skipEditLease || isKnownNonEditableHintFilename;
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
          ...(openReadOnly ? { read_only: true } : {}),
          ...(skipOpenSessionLease ? { skip_edit_lease: true } : {}),
        }),
    );
    const docId = doc.document_session_id;
    await refreshSnapshot(new Set([docId]));
    if (!isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
      if (!openTabEntries.has(docId)) {
        void closeDocumentSession({ document_session_id: docId }).catch(() => {});
      }
      return;
    }
    await syncWatermarkForDocument(doc);
    if (!isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
      if (!openTabEntries.has(docId)) {
        destroyWatermarkForDocument(docId);
        void closeDocumentSession({ document_session_id: docId }).catch(() => {});
      }
      return;
    }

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
      if (
        !isDocumentEligibleForTabRegistration(docId, openTeardownGen) ||
        !isWikiDocumentStillEligibleForDisplay(doc)
      ) {
        if (!openTabEntries.has(docId)) {
          void closeDocumentSession({ document_session_id: docId }).catch(() => {});
        }
        handleIneligibleWikiDocument(docId);
        return;
      }
      if (doc.access_mode === "editable") {
        const openedEditable = await openExistingEditableMarkdownInWiki(doc, {
          openToSide: hint?.openToSide,
          expectedTeardownGen: openTeardownGen,
        });
        if (openedEditable) {
          openedSuccessfully = true;
          void workspaceBrowser.refreshEditLeases();
        }
      } else {
        const ctrl = createPerTabWikiController(docId);
        const entry: Extract<OpenDocumentTabEntry, { kind: "wiki" }> = {
          kind: "wiki",
          docId,
          controller: ctrl,
          paneEl: ctrl.getElement(),
        };
        const regResult = registerDocumentTab(doc, entry, {
          openToSide: hint?.openToSide,
          expectedTeardownGen: openTeardownGen,
          openedReadOnly: true,
          editLeasePresence: resolveEditLeasePresenceForOpenedDoc(doc, hint),
        });
        if (regResult === "ineligible") {
          return;
        }
        if (regResult === "duplicate_focused") {
          openedSuccessfully = true;
          return;
        }
        const descriptor = await ctrl.openViewOnlyDocument(
          docId,
          state.session?.session_id,
          workspaceBrowser.getActiveTree(),
        );
        if (
          descriptor &&
          (!isDocumentEligibleForTabRegistration(docId, openTeardownGen) ||
            !isWikiDocumentStillEligibleForDisplay(doc))
        ) {
          ctrl.purgeLocalOnly("session_inactive", false);
          handleIneligibleWikiDocument(docId);
          return;
        }
        if (descriptor) {
          refreshTabHeaderAndStatus(docId);
          openedSuccessfully = true;
        } else {
          cleanupClosedTabLocally(docId);
        }
      }
      return;
    }

    if (
      doc.access_mode === "editable" &&
      isEditableDocumentFilename(doc.original_filename)
    ) {
      await openDocumentInEditor(doc, {
        openToSide: hint?.openToSide,
        expectedTeardownGen: openTeardownGen,
      });
      if (!isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
        return;
      }
      const editorEntry = openTabEntries.get(docId);
      if (
        editorEntry?.kind === "editor" &&
        editorEntry.controller.getActiveDocumentId() === docId
      ) {
        openedSuccessfully = true;
        void workspaceBrowser.refreshEditLeases();
      } else {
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
      if (!isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
        if (!openTabEntries.has(docId)) {
          destroyWatermarkForDocument(docId);
          void closeDocumentSession({ document_session_id: docId }).catch(() => {});
        }
        return;
      }
      const ctrl = createPerTabViewerController(docId);
      const entry: Extract<OpenDocumentTabEntry, { kind: "viewer" }> = {
        kind: "viewer",
        docId,
        controller: ctrl,
        paneEl: ctrl.getElement(),
      };
      const regResult = registerDocumentTab(doc, entry, {
        openToSide: hint?.openToSide,
        expectedTeardownGen: openTeardownGen,
      });
      if (regResult === "ineligible") {
        return;
      }
      if (regResult === "duplicate_focused") {
        openedSuccessfully = true;
        return;
      }
      const descriptor = await ctrl.openDocument(
        docId,
        state.session?.session_id,
      );
      if (!isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
        ctrl.dispose();
        cleanupClosedTabLocally(docId);
        return;
      }
      if (descriptor) {
        refreshTabHeaderAndStatus(docId);
        openedSuccessfully = true;
      } else {
        cleanupClosedTabLocally(docId);
      }
      return;
    }

    openedSuccessfully = isDocumentEligibleForTabRegistration(
      docId,
      openTeardownGen,
    );
  });
  } finally {
    if (
      preAcquiredSelfLease &&
      state.session?.status === "authenticated" &&
      (preAcquiredSessionId === undefined ||
        state.session.session_id === preAcquiredSessionId)
    ) {
      const openDocsForResource = state.session.open_document_sessions.filter(
        (d) => d.workspace_id === workspaceId && d.resource_id === resourceId,
      );
      const hasRustBoundSelfLease = openDocsForResource.some(
        (d) =>
          d.access_mode === "editable" &&
          d.edit_lease?.acquired === true &&
          d.edit_lease.is_self === true,
      );
      const hasEditableOpenDoc = openDocsForResource.some(
        (d) => d.access_mode === "editable",
      );
      if (
        !openedSuccessfully &&
        !tabWorkspace.findTabByResource(workspaceId, resourceId)
      ) {
        void releaseDocumentEditLease({
          workspace_id: workspaceId,
          resource_id: resourceId,
          force: false,
          ...(preAcquiredSessionId !== undefined
            ? { expected_session_id: preAcquiredSessionId }
            : {}),
        }).catch(() => {});
      } else if (openedSuccessfully && !hasRustBoundSelfLease) {
        if (hasEditableOpenDoc) {
          void acquireDocumentEditLease({
            workspace_id: workspaceId,
            resource_id: resourceId,
            ...(preAcquiredSessionId !== undefined
              ? { expected_session_id: preAcquiredSessionId }
              : {}),
          })
            .then((rebound) => {
              if (rebound.acquired && rebound.is_self) {
                void workspaceBrowser.refreshEditLeases();
              }
            })
            .catch(() => {
              void releaseDocumentEditLease({
                workspace_id: workspaceId,
                resource_id: resourceId,
                force: false,
                ...(preAcquiredSessionId !== undefined
                  ? { expected_session_id: preAcquiredSessionId }
                  : {}),
              }).catch(() => {});
            });
        } else {
          void releaseDocumentEditLease({
            workspace_id: workspaceId,
            resource_id: resourceId,
            force: false,
            ...(preAcquiredSessionId !== undefined
              ? { expected_session_id: preAcquiredSessionId }
              : {}),
          }).catch(() => {});
        }
      }
    }
  }
  return openedSuccessfully;
  })();

  inFlightDocumentOpens.set(inFlightKey, openPromise);
  let result = false;
  try {
    result = await openPromise;
  } finally {
    if (inFlightDocumentOpens.get(inFlightKey) === openPromise) {
      inFlightDocumentOpens.delete(inFlightKey);
    }
  }

  if (pendingConflict.lease && hint) {
    const activeWorkspaceId = workspaceBrowser.getActiveWorkspaceId();
    const conflictModalContinuityValid =
      openTeardownGen === globalTeardownGeneration &&
      openWorkspaceSwitchGen === workspaceSwitchGeneration &&
      (activeWorkspaceId === null || activeWorkspaceId === workspaceId) &&
      !isDisplayProtectionBlocked() &&
      state.session?.status === "authenticated" &&
      (pendingConflict.sessionId === undefined ||
        state.session.session_id === pendingConflict.sessionId) &&
      !tabWorkspace.findTabByResource(workspaceId, resourceId);
    if (conflictModalContinuityValid) {
      openEditLeaseConflictModal(
        workspaceId,
        resourceId,
        deviceId,
        passphrase,
        pendingConflict.lease,
        hint,
      );
    }
  }

  return result;
}

async function handleOpenInMarkdownWiki(
  doc: OpenDocumentSessionDto,
): Promise<void> {
  const openTeardownGen = globalTeardownGeneration;
  await runAction(async () => {
    if (isDisplayProtectionBlocked()) {
      setBanner(null, getDisplayProtectionBlockedMessage());
      return;
    }
    const docId = doc.document_session_id;
    const existingEntry = openTabEntries.get(docId);
    if (existingEntry?.kind === "wiki") {
      const existingMode = existingEntry.controller.getMode();
      const desiredMode =
        doc.access_mode === "editable" ? "editable" : "view_only";
      if (existingMode === desiredMode) {
        tabWorkspace.activateTab(docId);
        return;
      }
      await closePreviousWikiSessionIfDifferent(
        existingEntry.docId,
        existingMode,
        `${docId}:reopen`,
        false,
      );
      cleanupClosedTabLocally(docId);
    } else if (tabWorkspace.getTab(docId)) {
      tabWorkspace.activateTab(docId);
      return;
    }
    const wmGate = await watermarkCoordinator.ensureMandatoryWatermarkReady(doc);
    if (!wmGate.ok) {
      setBanner(null, wmGate.reason);
      return;
    }
    if (
      !isDocumentEligibleForTabRegistration(docId, openTeardownGen) ||
      !isWikiDocumentStillEligibleForDisplay(doc)
    ) {
      handleIneligibleWikiDocument(docId);
      return;
    }
    if (doc.access_mode === "editable") {
      await openExistingEditableMarkdownInWiki(doc, {
        expectedTeardownGen: openTeardownGen,
      });
    } else {
      const ctrl = createPerTabWikiController(docId);
      const entry: Extract<OpenDocumentTabEntry, { kind: "wiki" }> = {
        kind: "wiki",
        docId,
        controller: ctrl,
        paneEl: ctrl.getElement(),
      };
      const regResult = registerDocumentTab(doc, entry, {
        expectedTeardownGen: openTeardownGen,
      });
      if (regResult !== "created") {
        return;
      }
      const descriptor = await ctrl.openViewOnlyDocument(
        docId,
        state.session?.session_id,
        workspaceBrowser.getActiveTree(),
      );
      if (
        descriptor &&
        (!isDocumentEligibleForTabRegistration(docId, openTeardownGen) ||
          !isWikiDocumentStillEligibleForDisplay(doc))
      ) {
        ctrl.purgeLocalOnly("session_inactive", false);
        handleIneligibleWikiDocument(docId);
        return;
      }
      if (!descriptor) {
        cleanupClosedTabLocally(docId);
      } else {
        refreshTabHeaderAndStatus(docId);
      }
    }
  });
}

async function handleOpenInSecureViewer(
  documentSessionId: string,
): Promise<void> {
  const openTeardownGen = globalTeardownGeneration;
  await runAction(async () => {
    if (isDisplayProtectionBlocked()) {
      setBanner(null, getDisplayProtectionBlockedMessage());
      return;
    }
    if (tabWorkspace.getTab(documentSessionId)) {
      tabWorkspace.activateTab(documentSessionId);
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
    if (
      !isDocumentEligibleForTabRegistration(documentSessionId, openTeardownGen)
    ) {
      return;
    }
    const ctrl = createPerTabViewerController(documentSessionId);
    const entry: Extract<OpenDocumentTabEntry, { kind: "viewer" }> = {
      kind: "viewer",
      docId: documentSessionId,
      controller: ctrl,
      paneEl: ctrl.getElement(),
    };
    const regResult = registerDocumentTab(doc, entry, {
      expectedTeardownGen: openTeardownGen,
    });
    if (regResult !== "created") {
      return;
    }
    const descriptor = await ctrl.openDocument(
      documentSessionId,
      state.session?.session_id,
    );
    if (
      !isDocumentEligibleForTabRegistration(documentSessionId, openTeardownGen)
    ) {
      ctrl.dispose();
      cleanupClosedTabLocally(documentSessionId);
      return;
    }
    if (!descriptor) {
      cleanupClosedTabLocally(documentSessionId);
    } else {
      refreshTabHeaderAndStatus(documentSessionId);
    }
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
  cleanupClosedTabLocally(docId);
  try {
    await refreshSnapshot();
  } catch {
    // Preserve original open error if snapshot refresh also fails during cleanup.
  }
}

async function closeOrphanedDocumentSessionBestEffort(
  docId: string,
): Promise<void> {
  try {
    await editorIoCloseDocument({
      document_session_id: docId,
      close_document_session: true,
    });
  } catch {
    try {
      await closeDocumentSession({
        document_session_id: docId,
      });
    } catch {
      // Best-effort cleanup so an IPC failure never masks the original open failure.
    }
  }
  cleanupClosedTabLocally(docId);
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
  options?: {
    openToSide?: boolean;
    expectedTeardownGen?: number;
    readOnly?: boolean;
    skipEditLease?: boolean;
    leasePosture?: "read_only" | "edit_anyway" | "acquire_direct";
    editLeaseHolderLabel?: string;
  },
): Promise<boolean> {
  const openTeardownGen =
    options?.expectedTeardownGen ?? globalTeardownGeneration;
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
        close_previous_sessions: false,
        ...(options?.readOnly ? { read_only: true } : {}),
        ...(options?.skipEditLease ? { skip_edit_lease: true } : {}),
      }),
  );
  const doc = opened.document;
  const docId = doc.document_session_id;
  try {
    await refreshSnapshot(new Set([docId]));
    if (!isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
      if (!openTabEntries.has(docId)) {
        await closeOrphanedLokOnFailure(docId, true);
      }
      return false;
    }
    watermarkCoordinator.setVerifiedSpec(docId, opened.watermark_spec);
    const wmGate = await watermarkCoordinator.ensureMandatoryWatermarkReady(doc);
    if (!wmGate.ok) {
      await closeOrphanedLokOnFailure(docId, true);
      setBanner(null, wmGate.reason);
      return false;
    }
    if (!isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
      if (!openTabEntries.has(docId)) {
        await closeOrphanedLokOnFailure(docId, true);
      }
      return false;
    }
    const ctrl = createPerTabLokController(docId);
    const entry: Extract<OpenDocumentTabEntry, { kind: "lok" }> = {
      kind: "lok",
      docId,
      controller: ctrl,
      paneEl: ctrl.getElement(),
    };
    const regResult = registerDocumentTab(doc, entry, {
      openToSide: options?.openToSide,
      expectedTeardownGen: openTeardownGen,
      openedReadOnly: Boolean(options?.readOnly || doc.access_mode !== "editable"),
      editLeasePresence: resolveEditLeasePresenceForOpenedDoc(doc, options),
    });
    if (regResult === "ineligible") {
      return false;
    }
    if (regResult === "duplicate_focused") {
      return true;
    }
    const openedInUi = await ctrl.openOpenedDocument(
      opened,
      state.session?.session_id,
      { closeDocumentSessionOnFailure: true },
    );
    if (!isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
      ctrl.purgeLocalOnly("ineligible_open");
      cleanupClosedTabLocally(docId);
      return false;
    }
    if (!openedInUi) {
      cleanupClosedTabLocally(docId);
      await refreshSnapshot();
      return false;
    }
    refreshTabHeaderAndStatus(docId);
  } catch (err) {
    await closeOrphanedLokOnFailure(docId, true);
    throw err;
  }
  return true;
}

async function handleOpenExistingInLok(
  doc: OpenDocumentSessionDto,
): Promise<void> {
  const openTeardownGen = globalTeardownGeneration;
  await runAction(async () => {
    if (isDisplayProtectionBlocked()) {
      setBanner(null, getDisplayProtectionBlockedMessage());
      return;
    }
    const docId = doc.document_session_id;
    if (tabWorkspace.getTab(docId)) {
      tabWorkspace.activateTab(docId);
      return;
    }
    const wmGate = await watermarkCoordinator.ensureMandatoryWatermarkReady(doc);
    if (!wmGate.ok) {
      setBanner(null, wmGate.reason);
      return;
    }
    if (!isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
      return;
    }
    const opened = await lokOpenDocument({
      document_session_id: docId,
      expected_session_id: state.session?.session_id,
      close_previous_sessions: false,
      ...(doc.access_mode !== "editable" ? { read_only: true } : {}),
    });
    try {
      if (!isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
        if (!openTabEntries.has(docId)) {
          await closeOrphanedLokOnFailure(docId, false);
        }
        return;
      }
      watermarkCoordinator.setVerifiedSpec(docId, opened.watermark_spec);
      const ctrl = createPerTabLokController(docId);
      const entry: Extract<OpenDocumentTabEntry, { kind: "lok" }> = {
        kind: "lok",
        docId,
        controller: ctrl,
        paneEl: ctrl.getElement(),
      };
      const regResult = registerDocumentTab(doc, entry, {
        expectedTeardownGen: openTeardownGen,
        openedReadOnly: doc.access_mode !== "editable",
      });
      if (regResult !== "created") {
        return;
      }
      const openedInUi = await ctrl.openOpenedDocument(
        opened,
        state.session?.session_id,
        { closeDocumentSessionOnFailure: false },
      );
      if (!isDocumentEligibleForTabRegistration(docId, openTeardownGen)) {
        ctrl.purgeLocalOnly("ineligible_open");
        cleanupClosedTabLocally(docId);
        return;
      }
      if (!openedInUi) {
        cleanupClosedTabLocally(docId);
        await refreshSnapshot();
        return;
      }
      refreshTabHeaderAndStatus(docId);
    } catch (err) {
      await closeOrphanedLokOnFailure(docId, false);
      throw err;
    }
  });
}

async function executeCloseSingleDocumentTab(
  documentSessionId: string,
): Promise<void> {
  await runAction(async () => {
    const entry = openTabEntries.get(documentSessionId);
    openTabEntries.delete(documentSessionId);
    inFlightDraftRestores.delete(documentSessionId);
    inFlightDraftDiscards.delete(documentSessionId);
    inFlightConflictResolutions.delete(documentSessionId);
    draftAutosave.unregisterDocument(documentSessionId);
    clearTabRecoveryState(documentSessionId);
    if (draftConflictModal.getActiveDocumentSessionId() === documentSessionId) {
      draftConflictModal.close(false);
    }
    if (
      overwriteConflictModal.getActiveDocumentSessionId() === documentSessionId
    ) {
      overwriteConflictModal.close("tab_closed", false);
    }
    destroyWatermarkForDocument(documentSessionId);
    tabWorkspace.removeTabImmediately(documentSessionId);

    if (state.session) {
      state.session = {
        ...state.session,
        open_document_sessions: state.session.open_document_sessions.filter(
          (d) => d.document_session_id !== documentSessionId,
        ),
      };
    }

    if (entry?.kind === "lok") {
      const closePromise = entry.controller.closeActiveDocument({
        notifyRust: true,
        reason: "close_tab",
      });
      render();
      await closePromise;
      await refreshSnapshot();
      void workspaceBrowser.refreshRecoverableDrafts();
      void workspaceBrowser.refreshEditLeases();
      showToast("Document closed", "info");
      return;
    }

    if (entry?.kind === "wiki") {
      const closePromise = entry.controller.closeActiveDocument({
        notifyRust: true,
        reason: "close_tab",
      });
      render();
      await closePromise;
      await refreshSnapshot();
      void workspaceBrowser.refreshRecoverableDrafts();
      void workspaceBrowser.refreshEditLeases();
      showToast("Document closed", "info");
      return;
    }

    if (entry?.kind === "viewer") {
      const closePromise = entry.controller.closeActiveDocument({
        notifyRust: true,
        reason: "close_tab",
      });
      entry.controller.dispose();
      render();
      await closePromise;
      await refreshSnapshot();
      showToast("Document closed", "info");
      return;
    }

    if (entry?.kind === "editor") {
      entry.controller.wipeForPurge("close_tab");
      entry.wrapperEl.replaceChildren();
      render();
      await editorIoCloseDocument({
        document_session_id: documentSessionId,
        close_document_session: true,
      });
      await refreshSnapshot();
      void workspaceBrowser.refreshRecoverableDrafts();
      void workspaceBrowser.refreshEditLeases();
      showToast("Document closed", "info");
      return;
    }

    render();
    await closeDocumentSession({
      document_session_id: documentSessionId,
    });
    await refreshSnapshot();
    void workspaceBrowser.refreshRecoverableDrafts();
    void workspaceBrowser.refreshEditLeases();
    showToast("Document closed", "info");
  });
}

async function handleCloseDocument(documentSessionId: string): Promise<void> {
  await executeCloseSingleDocumentTab(documentSessionId);
}

function isPathAffectedByDeletion(
  virtualPath: string,
  targetPath: string,
  itemKind: WorkspaceItemKind,
): boolean {
  const normalizedPath = normalizeFolderPath(virtualPath);
  const normalizedTarget = normalizeFolderPath(targetPath);
  if (normalizedPath === normalizedTarget) {
    return true;
  }
  return (
    itemKind === "folder" && normalizedPath.startsWith(`${normalizedTarget}/`)
  );
}

async function closeDocumentTabsForDeletedPaths(
  workspaceId: string,
  targetPath: string,
  itemKind: WorkspaceItemKind,
): Promise<void> {
  if (editLeaseModal.getActiveWorkspaceId() === workspaceId) {
    const activeLeasePath = editLeaseModal.getActiveVirtualPath();
    if (
      !activeLeasePath ||
      isPathAffectedByDeletion(activeLeasePath, targetPath, itemKind)
    ) {
      editLeaseModal.close("item_deleted", false);
    }
  }
  const affectedIds = new Set<string>();
  for (const tab of tabWorkspace.getTabs()) {
    if (
      tab.workspaceId === workspaceId &&
      isPathAffectedByDeletion(tab.virtualPath, targetPath, itemKind)
    ) {
      affectedIds.add(tab.documentSessionId);
    }
  }
  for (const doc of state.session?.open_document_sessions ?? []) {
    if (
      doc.workspace_id === workspaceId &&
      isPathAffectedByDeletion(doc.virtual_path, targetPath, itemKind)
    ) {
      affectedIds.add(doc.document_session_id);
    }
  }
  if (affectedIds.size === 0) {
    return;
  }

  const removedEntries = new Map<string, OpenDocumentTabEntry | undefined>();
  for (const docId of affectedIds) {
    removedEntries.set(docId, openTabEntries.get(docId));
    openTabEntries.delete(docId);
    inFlightDraftRestores.delete(docId);
    inFlightDraftDiscards.delete(docId);
    inFlightConflictResolutions.delete(docId);
    draftAutosave.unregisterDocument(docId);
    clearTabRecoveryState(docId);
    if (draftConflictModal.getActiveDocumentSessionId() === docId) {
      draftConflictModal.close(false);
    }
    if (overwriteConflictModal.getActiveDocumentSessionId() === docId) {
      overwriteConflictModal.close("item_deleted", false);
    }
    destroyWatermarkForDocument(docId);
    tabWorkspace.removeTabImmediately(docId);
  }
  if (state.session) {
    state.session = {
      ...state.session,
      open_document_sessions: state.session.open_document_sessions.filter(
        (doc) => !affectedIds.has(doc.document_session_id),
      ),
    };
  }
  render();

  const isNotFound = (err: unknown): boolean =>
    parseIpcError(err)?.code === "document_session_not_found";

  for (const [docId, entry] of removedEntries.entries()) {
    // Scrub local controller state first without invoking controller-level
    // `closeActiveDocument({ notifyRust: true })`, which swallows IPC errors,
    // emits red error banners, and prevents `closeDocumentSession` fallback.
    let wikiWasViewOnly = false;
    if (entry?.kind === "lok") {
      entry.controller.purgeLocalOnly("item_deleted");
    } else if (entry?.kind === "wiki") {
      wikiWasViewOnly = entry.controller.getMode() === "view_only";
      entry.controller.purgeLocalOnly("item_deleted", false);
    } else if (entry?.kind === "viewer") {
      try {
        await entry.controller.purgeLocalOnly("item_deleted");
      } finally {
        entry.controller.dispose();
      }
    } else if (entry?.kind === "editor") {
      entry.controller.wipeForPurge("item_deleted");
      entry.wrapperEl.replaceChildren();
    }

    let needsFallbackClose = !entry;
    if (entry?.kind === "lok") {
      try {
        await lokCloseDocument({
          document_session_id: docId,
          close_document_session: true,
        });
      } catch (err) {
        if (!isNotFound(err)) {
          needsFallbackClose = true;
        }
      }
    } else if (entry?.kind === "wiki") {
      try {
        if (wikiWasViewOnly) {
          await closeViewOnlyDocument({
            document_session_id: docId,
            expected_session_id: state.session?.session_id,
          });
        } else {
          await editorIoCloseDocument({
            document_session_id: docId,
            close_document_session: true,
          });
        }
      } catch (err) {
        if (!isNotFound(err)) {
          needsFallbackClose = true;
        }
      }
    } else if (entry?.kind === "viewer") {
      try {
        await closeViewOnlyDocument({
          document_session_id: docId,
          expected_session_id: state.session?.session_id,
        });
      } catch (err) {
        if (!isNotFound(err)) {
          needsFallbackClose = true;
        }
      }
    } else if (entry?.kind === "editor") {
      try {
        await editorIoCloseDocument({
          document_session_id: docId,
          close_document_session: true,
        });
      } catch (err) {
        if (!isNotFound(err)) {
          needsFallbackClose = true;
        }
      }
    }

    if (needsFallbackClose) {
      try {
        await closeDocumentSession({ document_session_id: docId });
      } catch (err) {
        if (!isNotFound(err)) {
          // Best-effort teardown; ignore residual close errors after delete.
        }
      }
    }
  }

  await refreshSnapshot();
}

async function syncOpenTabsAfterRenameOrMove(
  workspaceId: string,
  itemKind: WorkspaceItemKind,
  oldPath: string,
  newPath: string,
): Promise<void> {
  let anyUpdated = false;
  const syncedDocIds = new Set<string>();
  const syncControllerPath = (
    docId: string,
    virtualPath: string,
    filename: string,
  ): void => {
    if (syncedDocIds.has(docId)) {
      return;
    }
    const entry = openTabEntries.get(docId);
    if (!entry) {
      return;
    }
    if (
      entry.kind === "wiki" ||
      entry.kind === "viewer" ||
      entry.kind === "editor"
    ) {
      entry.controller.syncActiveVirtualPath(virtualPath, filename);
      syncedDocIds.add(docId);
    }
  };

  for (const tab of tabWorkspace.getTabs()) {
    if (tab.workspaceId !== workspaceId) {
      continue;
    }
    const rewritten = rewritePathAfterRenameOrMove(
      tab.virtualPath,
      oldPath,
      newPath,
      itemKind,
    );
    if (!rewritten) {
      continue;
    }
    const filename =
      rewritten.split("/").filter(Boolean).pop() ?? tab.filename;
    const effectiveMimeHint =
      filename !== tab.filename && filename.includes(".") ? "" : tab.mimeHint;
    const iconKind = deriveTabIconKind(filename, effectiveMimeHint);
    tabWorkspace.updateTabMeta(tab.tabId, {
      filename,
      virtualPath: rewritten,
      iconKind,
      mimeHint: effectiveMimeHint,
    });
    syncControllerPath(tab.documentSessionId, rewritten, filename);
    anyUpdated = true;
  }

  if (state.session) {
    let sessionDocsChanged = false;
    const nextDocs = state.session.open_document_sessions.map((doc) => {
      if (doc.workspace_id !== workspaceId) {
        return doc;
      }
      const rewritten = rewritePathAfterRenameOrMove(
        doc.virtual_path,
        oldPath,
        newPath,
        itemKind,
      );
      if (!rewritten) {
        return doc;
      }
      sessionDocsChanged = true;
      const filename =
        rewritten.split("/").filter(Boolean).pop() ?? doc.original_filename;
      syncControllerPath(doc.document_session_id, rewritten, filename);
      return {
        ...doc,
        virtual_path: rewritten,
        original_filename: filename,
      };
    });
    if (sessionDocsChanged) {
      state.session = {
        ...state.session,
        open_document_sessions: nextDocs,
      };
      anyUpdated = true;
    }
  }

  if (anyUpdated) {
    await refreshSnapshot();
  }
}

function handleGlobalEscapeKey(): boolean {
  if (jitAuth.isPromptOpen()) {
    if (!jitAuth.isPromptBusy()) {
      jitAuth.cancelActivePrompt("escape");
    }
    return true;
  }
  if (tabWorkspace.hasPendingDirtyClosePrompt()) {
    void tabWorkspace.resolveDirtyClosePrompt("cancel");
    return true;
  }
  if (draftConflictModal.isOpen()) {
    if (!draftConflictModal.isBusy()) {
      draftConflictModal.cancel(true);
    }
    return true;
  }
  if (overwriteConflictModal.isOpen()) {
    if (!overwriteConflictModal.isBusy()) {
      overwriteConflictModal.cancel(true);
    }
    return true;
  }
  if (editLeaseModal.isOpen()) {
    if (!editLeaseModal.isBusy()) {
      if (!editLeaseModal.cancelReleaseConfirmation()) {
        editLeaseModal.cancel(true);
      }
    }
    return true;
  }
  if (contextualModal.isOpen()) {
    contextualModal.close();
    return true;
  }
  if (shareModal.isOpen()) {
    if (!shareModal.isBusy()) {
      shareModal.close();
    }
    return true;
  }
  if (moveModal.isOpen()) {
    if (!moveModal.isBusy()) {
      moveModal.close("escape");
    }
    return true;
  }
  if (keyRefreshModal.isOpen()) {
    if (!keyRefreshModal.isBusy()) {
      keyRefreshModal.close("escape");
    }
    return true;
  }
  if (state.settingsModalOpen) {
    if (
      state.activeSettingsTab === "devices" &&
      (devicesSettingsPanel.isRevoking() || devicesSettingsPanel.isApproving())
    ) {
      return true;
    }
    if (
      state.activeSettingsTab === "devices" &&
      devicesSettingsPanel.cancelConfirmation()
    ) {
      return true;
    }
    closeSettingsModal();
    return true;
  }
  if (tabWorkspace.closeTransientMenus()) {
    return true;
  }
  return workspaceBrowser.closeTransientMenus();
}

function attachGlobalHubListeners(): void {
  if (globalHubListenersAttached || typeof document === "undefined") {
    return;
  }
  globalHubListenersAttached = true;

  if (typeof window !== "undefined") {
    window.addEventListener("beforeunload", (event) => {
      if (!windowCloseApproved && tabWorkspace.hasDirtyTabs()) {
        event.preventDefault();
        event.returnValue = "";
      }
    });
  }

  document.addEventListener(
    "keydown",
    (event) => {
      recordUserActivity(event);
      if (event.key === "Escape") {
        if (handleGlobalEscapeKey()) {
          event.preventDefault();
          event.stopImmediatePropagation?.();
        }
        return;
      }

      if (!isWorkspaceUnlocked()) {
        return;
      }

      const modalOpen =
        state.settingsModalOpen ||
        jitAuth.isPromptOpen() ||
        draftConflictModal.isOpen() ||
        overwriteConflictModal.isOpen() ||
        editLeaseModal.isOpen() ||
        contextualModal.isOpen() ||
        shareModal.isOpen() ||
        moveModal.isOpen() ||
        keyRefreshModal.isOpen() ||
        tabWorkspace.hasPendingDirtyClosePrompt();

      const target = event.target as HTMLElement | null;
      const lokCanvasFocused =
        lokController.hasCanvasFocus() || hasAnyLokCanvasFocus();
      const tabShortcut = classifyTabWorkspaceShortcut({
        key: event.key,
        code: event.code,
        ctrlKey: event.ctrlKey,
        metaKey: event.metaKey,
        shiftKey: event.shiftKey,
        altKey: event.altKey,
        workspaceUnlocked: true,
        modalOpen,
        activeTabId: tabWorkspace.getActiveTabId(),
        focusMode: tabWorkspace.isFocusMode(),
        lokCanvasHasFocus: lokCanvasFocused,
        targetTagName: target?.tagName,
        targetIsContentEditable: Boolean(
          target !== null && target.isContentEditable,
        ),
      });

      if (tabShortcut === "toggle_focus_mode") {
        event.preventDefault();
        event.stopImmediatePropagation?.();
        tabWorkspace.toggleFocusMode();
        return;
      }
      if (tabShortcut === "close_active_tab") {
        event.preventDefault();
        event.stopImmediatePropagation?.();
        void tabWorkspace.requestCloseTab(tabWorkspace.getFocusedPaneTabId());
        return;
      }
      if (tabShortcut === "next_tab") {
        event.preventDefault();
        event.stopImmediatePropagation?.();
        tabWorkspace.cycleTab(1);
        return;
      }
      if (tabShortcut === "prev_tab") {
        event.preventDefault();
        event.stopImmediatePropagation?.();
        tabWorkspace.cycleTab(-1);
        return;
      }
      if (tabShortcut === "jump_files_tab") {
        event.preventDefault();
        event.stopImmediatePropagation?.();
        tabWorkspace.activateTab(FILES_TAB_ID);
        return;
      }

      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        if (modalOpen) {
          return;
        }
        if (lokController.hasCanvasFocus() || hasAnyLokCanvasFocus()) {
          return;
        }
        if (
          !shouldTriggerHubSearchShortcut({
            key: event.key,
            metaKey: event.metaKey,
            ctrlKey: event.ctrlKey,
            altKey: event.altKey,
            shiftKey: event.shiftKey,
            settingsModalOpen: state.settingsModalOpen,
            jitOrContextualModalOpen:
              jitAuth.isPromptOpen() ||
              draftConflictModal.isOpen() ||
              overwriteConflictModal.isOpen() ||
              editLeaseModal.isOpen() ||
              contextualModal.isOpen() ||
              shareModal.isOpen() ||
              moveModal.isOpen() ||
              keyRefreshModal.isOpen(),
            lokCanvasHasFocus: lokCanvasFocused,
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
        if (!tabWorkspace.isFilesTabActive()) {
          tabWorkspace.activateTab(FILES_TAB_ID);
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
        if (modalOpen || isDisplayProtectionBlocked()) {
          return;
        }
        const focusedTabId = tabWorkspace.getFocusedPaneTabId();
        const focusedEntry = openTabEntries.get(focusedTabId);
        if (focusedEntry?.kind === "lok") {
          event.preventDefault();
          event.stopImmediatePropagation?.();
          if (!focusedEntry.controller.isReadOnly()) {
            focusedEntry.controller.triggerSave(false);
          }
          return;
        }
        if (focusedEntry?.kind === "wiki") {
          event.preventDefault();
          event.stopImmediatePropagation?.();
          if (focusedEntry.controller.getMode() === "editable") {
            focusedEntry.controller.triggerSave(false);
          }
          return;
        }
        if (focusedEntry?.kind === "editor") {
          event.preventDefault();
          event.stopImmediatePropagation?.();
          if (!focusedEntry.controller.isReadOnly()) {
            void saveTabById(focusedTabId);
          }
          return;
        }
        const activeEditorDocId = getActiveEditorDocumentId();
        if (activeEditorDocId) {
          event.preventDefault();
          event.stopImmediatePropagation?.();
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
            canRefreshWorkspaceKeys: () =>
              canRotateWorkspaceKeysById(
                resolveWorkspaceIdForDocumentSession(activeEditorDocId),
              ),
            onRefreshWorkspaceKeys: () => {
              const wsId =
                resolveWorkspaceIdForDocumentSession(activeEditorDocId);
              if (wsId) {
                openWorkspaceKeyRefreshModalById(wsId);
              }
            },
          });
        }
      }
    },
    true,
  );

  document.addEventListener("pointerdown", recordUserActivity, {
    capture: true,
    passive: true,
  });
  document.addEventListener("input", recordUserActivity, {
    capture: true,
    passive: true,
  });
  document.addEventListener("wheel", recordUserActivity, {
    capture: true,
    passive: true,
  });
  document.addEventListener("pointermove", recordThrottledPointerActivity, {
    capture: true,
    passive: true,
  });

  document.addEventListener("click", (event) => {
    const target = event.target as HTMLElement | null;
    if (!target || typeof target.closest !== "function") {
      return;
    }
    if (
      !target.closest(".tab-overflow-wrap") &&
      !target.closest(".veil-tab-item")
    ) {
      tabWorkspace.closeTransientMenus();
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

function handleSessionLockedEvent(evt: SessionPurgeEventDto): void {
  clearAuthSecretInputs();
  jitAuth.cancelActivePrompt(`session_locked:${evt.reason}`);
  contextualModal.close();
  shareModal.close();
  moveModal.close();
  overwriteConflictModal.close(`session_locked:${evt.reason}`, false);
  editLeaseModal.close(`session_locked:${evt.reason}`, false);
  teardownKeyAndDevicePanels(`session_locked:${evt.reason}`);
  toastManager.clearAll();
  state.settingsModalOpen = false;
  state.authInlineError = null;
  state.sessionRefreshFailed = false;
  detachInFlightSessionRefresh();
  lastUserActivityMs = 0;
  workspaceBrowser.purgeUiState(true);
  clearLocalActiveSessionState("locked");
  void purgeAllTabsAndExitFocusMode(`session_locked:${evt.reason}`);
  render();
  void refreshSnapshot();
}

function handleSessionPurgedEvent(evt: SessionPurgeEventDto): void {
  clearAuthSecretInputs();
  jitAuth.cancelActivePrompt(`session_purged:${evt.reason}`);
  contextualModal.close();
  shareModal.close();
  moveModal.close();
  overwriteConflictModal.close(`session_purged:${evt.reason}`, false);
  editLeaseModal.close(`session_purged:${evt.reason}`, false);
  teardownKeyAndDevicePanels(`session_purged:${evt.reason}`);
  toastManager.clearAll();
  state.settingsModalOpen = false;
  state.sessionRefreshFailed = false;
  detachInFlightSessionRefresh();
  lastUserActivityMs = 0;
  void purgeAllTabsAndExitFocusMode(`session_purged:${evt.reason}`);
  handleSessionPurgedPolicyEvent(evt, displayProtectionUiDeps);
}

async function bootstrap(): Promise<void> {
  attachGlobalHubListeners();
  startSessionHealthTimer();
  render();
  try {
    // Subscribe to display-protection transitions BEFORE querying startup status
    // so no startup degradation event can be missed.
    await onDisplayProtectionStatus((snapshot) => {
      applyDisplayProtectionSnapshot(snapshot, true);
    });
    await onWindowCloseRequested(() => {
      if (tabWorkspace.requestWindowClose()) {
        void finalizeApprovedWindowClose();
      }
    });
    await onSessionLocked(handleSessionLockedEvent);
    await onSessionPurged(handleSessionPurgedEvent);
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
      recordUserActivity();
      await workspaceBrowser.refreshDiscoveredWorkspaces();
      render();
    }
  } catch (err) {
    setBanner(null, formatIpcError(err));
    render();
  }
}

void bootstrap();
