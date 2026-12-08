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
        "Watermark specification document_session_id mismatch. Document access blocked fail-closed.",
      tamperLock: false,
    };
  }
  if (watermarkRequired && !spec.server_verified) {
    return {
      ok: false,
      reason:
        "Mandatory watermark specification was not server-verified. Document access blocked fail-closed.",
      tamperLock: false,
    };
  }
  if (watermarkRequired && !Number.isFinite(spec.server_time_utc_ms)) {
    return {
      ok: false,
      reason:
        "Mandatory watermark specification has an invalid server UTC baseline. Document access blocked fail-closed.",
      tamperLock: false,
    };
  }
  const claimExpiresMs = Date.parse(spec.claim_expires_at);
  if (watermarkRequired && !Number.isFinite(claimExpiresMs)) {
    return {
      ok: false,
      reason:
        "Mandatory watermark specification has a malformed capability claim expiration. Document access blocked fail-closed.",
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
        "Document capability claim has expired — close and reopen the document to re-verify access.",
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
  getDisplayedWikiDocId?: () => string | null;
  purgeWikiLocalOnly?: (reason: string) => Promise<unknown> | unknown;
  syncWikiWatermarkSpec?: (docId: string, spec: WatermarkSpecDto) => void;
  syncWikiWatermarkError?: (docId: string, errorMessage: string) => void;
  lockWikiViewportFailClosed?: (docId: string, reason: string) => void;
  getDisplayedLokDocId?: () => string | null;
  purgeLokLocalOnly?: (reason: string) => Promise<unknown> | unknown;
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
            if (this.deps.getDisplayedViewerDocId() === docId) {
              void this.deps.purgeViewerLocalOnly("watermark_verification_failed");
            }
            if (this.deps.getDisplayedWikiDocId?.() === docId) {
              void this.deps.purgeWikiLocalOnly?.("watermark_verification_failed");
            }
            if (this.deps.getDisplayedLokDocId?.() === docId) {
              void this.deps.purgeLokLocalOnly?.("watermark_verification_failed");
            }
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
        if (this.deps.getDisplayedViewerDocId() === docId) {
          void this.deps.purgeViewerLocalOnly("watermark_verification_failed");
        }
        if (this.deps.getDisplayedWikiDocId?.() === docId) {
          void this.deps.purgeWikiLocalOnly?.("watermark_verification_failed");
        }
        if (this.deps.getDisplayedLokDocId?.() === docId) {
          void this.deps.purgeLokLocalOnly?.("watermark_verification_failed");
        }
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
          "Document is tamper-locked fail-closed. Close and reopen the document to re-verify access.",
      };
    }

    if (!this.specs.has(docId) || this.inFlight.has(docId)) {
      await this.syncWatermarkForDocument(doc, false);
    }

    const activeSessionId = this.deps.getActiveSessionId();
    if (!activeSessionId || !this.deps.isDocumentActive(docId, activeSessionId)) {
      return {
        ok: false,
        reason:
          "Document session is no longer active. Access aborted fail-closed.",
      };
    }

    if (this.tamperLocked.has(docId)) {
      return {
        ok: false,
        reason:
          this.tamperLockedReasons.get(docId) ??
          "Document is tamper-locked fail-closed. Close and reopen the document to re-verify access.",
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
            "Mandatory server-verified watermark specification is unavailable. Document access blocked fail-closed.",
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
    if (this.deps.getDisplayedViewerDocId() === docId) {
      void this.deps.purgeViewerLocalOnly("watermark_fail_closed");
    }
    if (this.deps.getDisplayedWikiDocId?.() === docId) {
      void this.deps.purgeWikiLocalOnly?.("watermark_fail_closed");
    }
    if (this.deps.getDisplayedLokDocId?.() === docId) {
      void this.deps.purgeLokLocalOnly?.("watermark_fail_closed");
    }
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
      ? `OS display-capture protection failed (${snapshot.denial_reason}). Decrypted workspace trees and documents have been purged fail-closed.`
      : "OS display-capture protection failed. Decrypted workspace trees and documents have been purged fail-closed.";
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
      `OS display-capture protection failed: purged ${evt.purged_document_sessions} document session(s) and cleared decrypted UI state fail-closed.`,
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
    `Memory purge complete (${evt.reason}): scrubbed ${evt.purged_secret_targets} target(s).`,
  );
  deps.render();
  void deps.refreshSnapshot();
}

export function formatDisplayProtectionSummary(
  snapshot: DisplayProtectionSnapshotDto | null,
): string {
  if (!snapshot) {
    return "Checking OS protection…";
  }
  if (!snapshot.sensitive_documents_allowed) {
    return snapshot.denial_reason
      ? `BLOCKED (Fail-Closed) · ${snapshot.denial_reason}`
      : "BLOCKED (Fail-Closed)";
  }
  const verifiedCount = snapshot.windows.filter((w) => w.compliant).length;
  return `Active (${snapshot.configured_mode}, ${snapshot.enforcement}, ${verifiedCount}/${snapshot.windows.length} window(s))`;
}

export function formatSecurityPostureSummary(
  posture: DesktopSecurityPostureDto | null,
): string {
  if (!posture) {
    return "Probing OS sandbox…";
  }
  if (!posture.sandbox_compliant) {
    return posture.sandbox_denial_reason
      ? `BLOCKED (Fail-Closed) · ${posture.active_confinement_tier} · ${posture.sandbox_denial_reason}`
      : `BLOCKED (Fail-Closed) · ${posture.active_confinement_tier}`;
  }
  return `${posture.active_confinement_tier} (${posture.enforcement_mode}, ${posture.active_executor_name})`;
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
  status?: Pick<AppStatusDto, "key_wrap_algorithms"> | null,
): CryptoPostureDisplay {
  const posture = session?.crypto_posture ?? null;
  const algorithm = session?.device_key_algorithm ?? null;
  const deviceId = session?.active_device_id ?? null;

  if (
    posture === "pq_hybrid_x25519_mlkem768" ||
    algorithm === "x25519-mlkem768"
  ) {
    const badgeLabel = "PQ Hybrid (X25519 + ML-KEM-768)";
    const detail = deviceId
      ? `Active device ${deviceId} · NIST FIPS 203`
      : "NIST FIPS 203 hybrid KEM active";
    return {
      badgeLabel,
      detail,
      summary: deviceId ? `${badgeLabel} · ${deviceId}` : badgeLabel,
      tone: "pq-hybrid",
    };
  }

  if (posture === "classical_x25519" || algorithm === "x25519") {
    const badgeLabel = "Classical (X25519)";
    const detail = deviceId
      ? `Legacy v1 device ${deviceId} · upgrade via v2 hybrid enrollment`
      : "Legacy v1 classical compatibility mode";
    return {
      badgeLabel,
      detail,
      summary: deviceId
        ? `${badgeLabel} · ${deviceId} · legacy compatibility`
        : `${badgeLabel} · legacy compatibility`,
      tone: "classical",
    };
  }

  const pqSupported = Boolean(
    status?.key_wrap_algorithms?.some((alg) =>
      alg.startsWith("x25519-mlkem768-"),
    ),
  );
  if (pqSupported) {
    const detail =
      session && session.status === "authenticated"
        ? "Pending active device keystore"
        : "Sign in to inspect active device keystore";
    return {
      badgeLabel: "PQ Hybrid Ready",
      detail,
      summary: `PQ Hybrid Ready (X25519 + ML-KEM-768) · ${detail}`,
      tone: "pending",
    };
  }

  return {
    badgeLabel: "Pending Device",
    detail: "Sign in or enroll a device",
    summary: "Pending active device",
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

