/**
 * Zero-knowledge frontend security coordinators for Story #90:
 * - Mandatory `#44` awaitable watermark verification gating (High #1)
 * - Runtime fail-closed purge across BOTH editable and view-only viewports (High #1)
 * - OS display-capture protection startup & live event enforcement even at 0 open docs (Medium #4)
 *
 * Security Invariants:
 * - Zero CSS imports so Node `--experimental-strip-types` tests import and exercise
 *   this exact production module directly.
 * - Zero `Date.now()` clock trust (uses Rust-supplied `server_time_utc_ms` only).
 * - Zero `innerHTML`, zero inline styles, zero ambient network calls.
 */

import {
  formatIpcError,
  type AppStatusDto,
  type DesktopSecurityPostureDto,
  type DisplayProtectionSnapshotDto,
  type OpenDocumentSessionDto,
  type SessionPurgeEventDto,
  type SessionStateDto,
} from "./ipc.ts";
import type {
  GetDocumentWatermarkSpecRequest,
  ReportWatermarkFailClosedRequest,
  WatermarkSpecDto,
} from "./watermarkIpc.ts";

export type WatermarkSpecValidationResult =
  | { ok: true }
  | { ok: false; reason: string; tamperLock: boolean };

export type WatermarkGateResult =
  | { ok: true; spec: WatermarkSpecDto | null }
  | { ok: false; reason: string };

export function validateWatermarkSpecForOpen(
  doc: OpenDocumentSessionDto,
  spec: WatermarkSpecDto,
): WatermarkSpecValidationResult {
  const watermarkRequired = doc.watermark_required || spec.watermark_required;
  if (spec.document_session_id !== doc.document_session_id) {
    return {
      ok: false,
      reason:
        "Watermark verification did not match the current document. Please close and reopen the document.",
      tamperLock: false,
    };
  }
  if (watermarkRequired && !spec.server_verified) {
    return {
      ok: false,
      reason:
        "A verified watermark is required before this document can be opened.",
      tamperLock: false,
    };
  }
  if (watermarkRequired && !Number.isFinite(spec.server_time_utc_ms)) {
    return {
      ok: false,
      reason:
        "Unable to verify the server timestamp required for this document's watermark.",
      tamperLock: false,
    };
  }
  const claimExpiresMs = Date.parse(spec.claim_expires_at);
  if (watermarkRequired && !Number.isFinite(claimExpiresMs)) {
    return {
      ok: false,
      reason:
        "Unable to verify the access expiration for this document.",
      tamperLock: false,
    };
  }
  if (
    Number.isFinite(spec.server_time_utc_ms) &&
    Number.isFinite(claimExpiresMs) &&
    spec.server_time_utc_ms >= claimExpiresMs
  ) {
    return {
      ok: false,
      reason:
        "Your access to this document has expired. Close and reopen it to verify access again.",
      tamperLock: true,
    };
  }
  return { ok: true };
}

export interface DesktopWatermarkCoordinatorDeps {
  getActiveSessionId: () => string | null;
  isDocumentActive: (documentSessionId: string, expectedSessionId?: string) => boolean;
  getDocumentWatermarkSpec: (
    request: GetDocumentWatermarkSpecRequest,
  ) => Promise<WatermarkSpecDto>;
  reportWatermarkFailClosed?: (
    request: ReportWatermarkFailClosedRequest,
  ) => Promise<void>;
  syncEditorWatermarkSpec: (docId: string, spec: WatermarkSpecDto) => void;
  syncEditorWatermarkError: (docId: string, errorMessage: string) => void;
  lockEditorViewportFailClosed: (docId: string, reason: string) => void;
  getDisplayedViewerDocId: () => string | null;
  purgeViewerLocalOnly: (reason: string) => Promise<unknown> | unknown;
  purgeViewerDocumentLocalOnly?: (
    docId: string,
    reason: string,
  ) => Promise<unknown> | unknown;
  getDisplayedWikiDocId?: () => string | null;
  purgeWikiLocalOnly?: (reason: string) => Promise<unknown> | unknown;
  purgeWikiDocumentLocalOnly?: (
    docId: string,
    reason: string,
  ) => Promise<unknown> | unknown;
  syncWikiWatermarkSpec?: (docId: string, spec: WatermarkSpecDto) => void;
  syncWikiWatermarkError?: (docId: string, errorMessage: string) => void;
  lockWikiViewportFailClosed?: (docId: string, reason: string) => void;
  getDisplayedLokDocId?: () => string | null;
  purgeLokLocalOnly?: (reason: string) => Promise<unknown> | unknown;
  purgeLokDocumentLocalOnly?: (
    docId: string,
    reason: string,
  ) => Promise<unknown> | unknown;
  syncLokWatermarkSpec?: (docId: string, spec: WatermarkSpecDto) => void;
  syncLokWatermarkError?: (docId: string, errorMessage: string) => void;
  lockLokViewportFailClosed?: (docId: string, reason: string) => void;
  onStateChanged: () => void;
  onRuntimeFailClosed?: (docId: string, wasAlreadyLocked: boolean) => void;
}

export class DesktopWatermarkCoordinator {
  private readonly deps: DesktopWatermarkCoordinatorDeps;
  private readonly specs = new Map<string, WatermarkSpecDto>();
  private readonly errors = new Map<string, string>();
  private readonly inFlight = new Map<string, Promise<WatermarkSpecDto | null>>();
  private readonly tamperLocked = new Set<string>();
  private readonly tamperLockedReasons = new Map<string, string>();
  private readonly requestSeq = new Map<string, number>();
  private lifecycleEpoch = 0;

  constructor(deps: DesktopWatermarkCoordinatorDeps) {
    this.deps = deps;
  }

  private nextRequestSeq(documentSessionId: string): number {
    const next = (this.requestSeq.get(documentSessionId) ?? 0) + 1;
    this.requestSeq.set(documentSessionId, next);
    return next;
  }

  isInFlight(docId: string): boolean {
    return this.inFlight.has(docId);
  }

  getSpec(docId: string): WatermarkSpecDto | undefined {
    return this.specs.get(docId);
  }

  getError(docId: string): string | undefined {
    return this.errors.get(docId);
  }

  isTamperLocked(docId: string): boolean {
    return this.tamperLocked.has(docId);
  }

  getTamperLockedReason(docId: string): string | undefined {
    return this.tamperLockedReasons.get(docId);
  }

  /**
   * Fail-closed display eligibility check for mandatory `#44` watermarks.
   * Note `getSpec()` returns `WatermarkSpecDto | undefined` (never `null`), so
   * a missing (`undefined`) spec or recorded watermark error MUST fail closed.
   */
  isDocumentWatermarkEligibleForDisplay(doc: OpenDocumentSessionDto): boolean {
    const docId = doc.document_session_id;
    if (this.isTamperLocked(docId)) {
      return false;
    }
    if (
      doc.watermark_required &&
      (!this.getSpec(docId) || Boolean(this.getError(docId)))
    ) {
      return false;
    }
    return true;
  }

  setVerifiedSpec(docId: string, spec: WatermarkSpecDto): void {
    this.specs.set(docId, spec);
    this.errors.delete(docId);
  }

  setError(docId: string, errorMessage: string): void {
    this.specs.delete(docId);
    this.errors.set(docId, errorMessage);
  }

  markTamperLockedLocally(docId: string, reason?: string | null): void {
    this.tamperLocked.add(docId);
    if (reason) {
      this.tamperLockedReasons.set(docId, reason);
    }
  }

  getTrackedDocumentIds(extraIds?: Iterable<string>): Set<string> {
    const ids = new Set<string>([
      ...this.specs.keys(),
      ...this.errors.keys(),
      ...this.inFlight.keys(),
      ...this.tamperLocked.keys(),
      ...this.tamperLockedReasons.keys(),
    ]);
    if (extraIds) {
      for (const id of extraIds) {
        ids.add(id);
      }
    }
    return ids;
  }

  clearDocument(documentSessionId: string): void {
    this.nextRequestSeq(documentSessionId);
    this.specs.delete(documentSessionId);
    this.errors.delete(documentSessionId);
    this.inFlight.delete(documentSessionId);
    this.tamperLocked.delete(documentSessionId);
    this.tamperLockedReasons.delete(documentSessionId);
  }

  clearAll(): void {
    this.lifecycleEpoch += 1;
    this.requestSeq.clear();
    this.specs.clear();
    this.errors.clear();
    this.inFlight.clear();
    this.tamperLocked.clear();
    this.tamperLockedReasons.clear();
  }

  syncWatermarkForDocument(
    doc: OpenDocumentSessionDto,
    forceRefresh = false,
  ): Promise<WatermarkSpecDto | null> {
    const docId = doc.document_session_id;
    const expectedSessionId = this.deps.getActiveSessionId();
    if (!expectedSessionId) {
      return Promise.resolve(null);
    }
    if (!forceRefresh) {
      const existing = this.inFlight.get(docId);
      if (existing) {
        return existing;
      }
    }

    const epoch = this.lifecycleEpoch;
    const seq = this.nextRequestSeq(docId);
    const task = (async (): Promise<WatermarkSpecDto | null> => {
      try {
        const spec = await this.deps.getDocumentWatermarkSpec({
          document_session_id: docId,
          force_refresh: forceRefresh,
        });
        if (
          epoch !== this.lifecycleEpoch ||
          this.requestSeq.get(docId) !== seq
        ) {
          return null;
        }
        if (!this.deps.isDocumentActive(docId, expectedSessionId)) {
          return null;
        }
        const validation = validateWatermarkSpecForOpen(doc, spec);
        if (!validation.ok) {
          this.specs.delete(docId);
          this.errors.set(docId, validation.reason);
          if (validation.tamperLock) {
            this.recordRuntimeFailClosed(docId, validation.reason);
          } else {
            this.deps.syncEditorWatermarkError(docId, validation.reason);
            this.deps.syncWikiWatermarkError?.(docId, validation.reason);
            this.deps.syncLokWatermarkError?.(docId, validation.reason);
            this.purgeAffectedDocumentSubsystems(docId, "watermark_verification_failed");
          }
          return null;
        }
        this.specs.set(docId, spec);
        this.errors.delete(docId);
        this.deps.syncEditorWatermarkSpec(docId, spec);
        this.deps.syncWikiWatermarkSpec?.(docId, spec);
        this.deps.syncLokWatermarkSpec?.(docId, spec);
        return spec;
      } catch (err) {
        if (
          epoch !== this.lifecycleEpoch ||
          this.requestSeq.get(docId) !== seq
        ) {
          return null;
        }
        if (!this.deps.isDocumentActive(docId, expectedSessionId)) {
          return null;
        }
        const formattedErr = formatIpcError(err);
        this.specs.delete(docId);
        this.errors.set(docId, formattedErr);
        this.deps.syncEditorWatermarkError(docId, formattedErr);
        this.deps.syncWikiWatermarkError?.(docId, formattedErr);
        this.deps.syncLokWatermarkError?.(docId, formattedErr);
        this.purgeAffectedDocumentSubsystems(docId, "watermark_verification_failed");
        return null;
      } finally {
        if (
          epoch === this.lifecycleEpoch &&
          this.requestSeq.get(docId) === seq
        ) {
          this.inFlight.delete(docId);
          this.deps.onStateChanged();
        }
      }
    })();

    this.inFlight.set(docId, task);
    return task;
  }

  async ensureMandatoryWatermarkReady(
    doc: OpenDocumentSessionDto,
  ): Promise<WatermarkGateResult> {
    const docId = doc.document_session_id;
    if (this.tamperLocked.has(docId)) {
      return {
        ok: false,
        reason:
          this.tamperLockedReasons.get(docId) ??
          "Document access was locked for security. Close and reopen the document to continue.",
      };
    }

    if (!this.specs.has(docId) || this.inFlight.has(docId)) {
      await this.syncWatermarkForDocument(doc, false);
    }

    const activeSessionId = this.deps.getActiveSessionId();
    if (!activeSessionId || !this.deps.isDocumentActive(docId, activeSessionId)) {
      return {
        ok: false,
        reason: "This document session is no longer active.",
      };
    }

    if (this.tamperLocked.has(docId)) {
      return {
        ok: false,
        reason:
          this.tamperLockedReasons.get(docId) ??
          "Document access was locked for security. Close and reopen the document to continue.",
      };
    }

    const spec = this.specs.get(docId) ?? null;
    const wmError = this.errors.get(docId);
    if (wmError) {
      return { ok: false, reason: wmError };
    }
    if (doc.watermark_required) {
      if (!spec) {
        return {
          ok: false,
          reason:
            "A verified watermark is unavailable. Access to this document is temporarily blocked.",
        };
      }
      const validation = validateWatermarkSpecForOpen(doc, spec);
      if (!validation.ok) {
        return { ok: false, reason: validation.reason };
      }
    } else if (spec) {
      const validation = validateWatermarkSpecForOpen(doc, spec);
      if (!validation.ok) {
        return { ok: false, reason: validation.reason };
      }
    }

    return { ok: true, spec };
  }

  recordRuntimeFailClosed(docId: string, reason: string): void {
    const wasAlreadyLocked = this.tamperLocked.has(docId);
    this.tamperLocked.add(docId);
    if (reason) {
      this.tamperLockedReasons.set(docId, reason);
    }
    this.deps.lockEditorViewportFailClosed(docId, reason);
    this.deps.lockWikiViewportFailClosed?.(docId, reason);
    this.deps.lockLokViewportFailClosed?.(docId, reason);
    this.purgeAffectedDocumentSubsystems(docId, "watermark_fail_closed");
    if (this.deps.reportWatermarkFailClosed) {
      void this.deps
        .reportWatermarkFailClosed({
          document_session_id: docId,
          reason: reason || "runtime_watermark_fail_closed",
        })
        .catch(() => undefined);
    }
    this.deps.onRuntimeFailClosed?.(docId, wasAlreadyLocked);
  }

  private purgeAffectedDocumentSubsystems(docId: string, reason: string): void {
    if (this.deps.purgeViewerDocumentLocalOnly) {
      void this.deps.purgeViewerDocumentLocalOnly(docId, reason);
    } else if (this.deps.getDisplayedViewerDocId() === docId) {
      void this.deps.purgeViewerLocalOnly(reason);
    }

    if (this.deps.purgeWikiDocumentLocalOnly) {
      void this.deps.purgeWikiDocumentLocalOnly(docId, reason);
    } else if (this.deps.getDisplayedWikiDocId?.() === docId) {
      void this.deps.purgeWikiLocalOnly?.(reason);
    }

    if (this.deps.purgeLokDocumentLocalOnly) {
      void this.deps.purgeLokDocumentLocalOnly(docId, reason);
    } else if (this.deps.getDisplayedLokDocId?.() === docId) {
      void this.deps.purgeLokLocalOnly?.(reason);
    }
  }
}

export interface DisplayProtectionUiDeps {
  setDisplayProtection: (snapshot: DisplayProtectionSnapshotDto) => void;
  purgeWorkspaceBrowser: (clearDiscoveredWorkspaces: boolean) => void;
  destroyAllWatermarks: (clearMetadata: boolean) => void;
  wipeEditorViewport: (reason: string) => void;
  purgeViewerLocalOnly: (reason: string) => Promise<unknown> | unknown;
  purgeWikiLocalOnly?: (reason: string) => Promise<unknown> | unknown;
  purgeLokLocalOnly?: (reason: string) => Promise<unknown> | unknown;
  clearOpenDocumentSessions: () => void;
  setErrorBanner: (message: string) => void;
  setNoticeBanner: (message: string) => void;
  clearAuthSecretInputs: () => void;
  clearLocalActiveSessionState: (nextStatus: "locked" | "unauthenticated") => void;
  render: () => void;
  refreshSnapshot: () => Promise<unknown> | unknown;
  refreshDisplayProtectionStatus?: () => Promise<unknown> | unknown;
}

export function applyDisplayProtectionPolicySnapshot(
  snapshot: DisplayProtectionSnapshotDto,
  fromEvent: boolean,
  deps: DisplayProtectionUiDeps,
): boolean {
  deps.setDisplayProtection(snapshot);
  if (!snapshot.sensitive_documents_allowed) {
    // Medium #4: Unconditionally scrub all decrypted UI state (workspace tree,
    // viewer canvases, editor buffers, wiki panes, LOK canvas tiles, watermarks, open doc list)
    // even when 0 docs are open.
    deps.purgeWorkspaceBrowser(false);
    deps.destroyAllWatermarks(true);
    deps.wipeEditorViewport("display_protection_failed");
    void deps.purgeViewerLocalOnly("display_protection_failed");
    void deps.purgeWikiLocalOnly?.("display_protection_failed");
    void deps.purgeLokLocalOnly?.("display_protection_failed");
    deps.clearOpenDocumentSessions();
    const detail = snapshot.denial_reason
      ? `Screen capture protection was interrupted (${snapshot.denial_reason}). Open workspaces and documents have been cleared from memory.`
      : "Screen capture protection was interrupted. Open workspaces and documents have been cleared from memory.";
    deps.setErrorBanner(detail);
    deps.render();
    if (fromEvent) {
      void deps.refreshSnapshot();
    }
    return true;
  }

  deps.render();
  return false;
}

export function handleSessionPurgedPolicyEvent(
  evt: SessionPurgeEventDto,
  deps: DisplayProtectionUiDeps,
): void {
  if (evt.reason === "display_protection_failed") {
    deps.purgeWorkspaceBrowser(false);
    deps.destroyAllWatermarks(true);
    deps.wipeEditorViewport("display_protection_failed");
    void deps.purgeViewerLocalOnly("display_protection_failed");
    void deps.purgeWikiLocalOnly?.("display_protection_failed");
    void deps.purgeLokLocalOnly?.("display_protection_failed");
    deps.clearOpenDocumentSessions();
    deps.setErrorBanner(
      "Screen capture protection was interrupted. Open documents have been closed and cleared from memory.",
    );
    deps.render();
    void deps.refreshSnapshot();
    void deps.refreshDisplayProtectionStatus?.();
    return;
  }

  deps.clearAuthSecretInputs();
  deps.purgeWorkspaceBrowser(true);
  deps.clearLocalActiveSessionState("unauthenticated");
  void deps.purgeViewerLocalOnly(`session_purged:${evt.reason}`);
  void deps.purgeWikiLocalOnly?.(`session_purged:${evt.reason}`);
  void deps.purgeLokLocalOnly?.(`session_purged:${evt.reason}`);
  deps.wipeEditorViewport(evt.reason);
  deps.setNoticeBanner(
    "Session ended. All open documents and keys have been cleared from memory.",
  );
  deps.render();
  void deps.refreshSnapshot();
}

export function formatDisplayProtectionSummary(
  snapshot: DisplayProtectionSnapshotDto | null,
): string {
  if (!snapshot) {
    return "Checking…";
  }
  if (!snapshot.sensitive_documents_allowed) {
    return snapshot.denial_reason
      ? `Blocked — ${snapshot.denial_reason}`
      : "Blocked";
  }
  const verifiedCount = snapshot.windows.filter((w) => w.compliant).length;
  return `Active (${verifiedCount}/${snapshot.windows.length} window${snapshot.windows.length === 1 ? "" : "s"} protected)`;
}

export function formatSecurityPostureSummary(
  posture: DesktopSecurityPostureDto | null,
): string {
  if (!posture) {
    return "Checking…";
  }
  if (!posture.sandbox_compliant) {
    return posture.sandbox_denial_reason
      ? `Blocked (${posture.active_confinement_tier}) — ${posture.sandbox_denial_reason}`
      : `Blocked (${posture.active_confinement_tier})`;
  }
  return `Active (${posture.active_confinement_tier})`;
}

export type CryptoPostureTone = "pq-hybrid" | "classical" | "pending";

export interface CryptoPostureDisplay {
  badgeLabel: string;
  detail: string;
  summary: string;
  tone: CryptoPostureTone;
}

export function describeCryptoPosture(
  session: Pick<
    SessionStateDto,
    "status" | "active_device_id" | "crypto_posture" | "device_key_algorithm"
  > | null,
  _status?: Pick<AppStatusDto, "key_wrap_algorithms"> | null,
): CryptoPostureDisplay {
  const posture = session?.crypto_posture ?? null;
  const algorithm = session?.device_key_algorithm ?? null;

  if (
    posture === "pq_hybrid_x25519_mlkem768" ||
    algorithm === "x25519-mlkem768"
  ) {
    const badgeLabel = "Post-Quantum Protected";
    const detail = "Hybrid quantum-resistant encryption active";
    return {
      badgeLabel,
      detail,
      summary: `${badgeLabel} — ${detail}`,
      tone: "pq-hybrid",
    };
  }

  if (posture === "classical_x25519" || algorithm === "x25519") {
    const badgeLabel = "Standard Encryption";
    const detail =
      "Legacy device key — re-enroll this device via CLI for post-quantum protection";
    return {
      badgeLabel,
      detail,
      summary: `${badgeLabel} — ${detail}`,
      tone: "classical",
    };
  }

  const badgeLabel = "Ready";
  const detail =
    session?.status === "authenticated"
      ? "Open a workspace to verify active device protection"
      : "Sign in to verify device protection";
  return {
    badgeLabel,
    detail,
    summary: `${badgeLabel} — ${detail}`,
    tone: "pending",
  };
}

export function formatCryptoPostureSummary(
  session: Pick<
    SessionStateDto,
    "status" | "active_device_id" | "crypto_posture" | "device_key_algorithm"
  > | null,
  status?: Pick<AppStatusDto, "key_wrap_algorithms"> | null,
): string {
  return describeCryptoPosture(session, status).summary;
}

export function formatStorageStatusSummary(
  status: Pick<
    AppStatusDto,
    "storage_backend" | "storage_configured" | "sync_root_configured"
  > | null,
): string {
  if (!status) {
    return "Checking…";
  }
  const backendKey = (status.storage_backend ?? "").trim().toLowerCase();
  let label: string;
  switch (backendKey) {
    case "nextcloud":
      label = "Nextcloud";
      break;
    case "nextcloud-local":
      label = "Nextcloud (Local Folder)";
      break;
    case "s3":
      label = "Amazon S3";
      break;
    case "onedrive":
      label = "OneDrive";
      break;
    case "gdrive":
      label = "Google Drive";
      break;
    default:
      label = "Cloud Storage";
      break;
  }
  const configured = status.storage_configured ?? status.sync_root_configured;
  return `${label} — ${configured ? "Connected" : "Not configured"}`;
}


