/**
 * CSP-Safe Interactive Settings -> Devices Panel Controller (Story #183).
 *
 * Security & CSP Invariants:
 * - ZERO `.css` imports here (`./devicesSettingsPanel.css` is imported centrally in `main.ts`)
 *   so this module is directly testable under Node 22 `--experimental-strip-types`.
 * - Pure DOM construction (`document.createElement`, `textContent`): ZERO `innerHTML`,
 *   `outerHTML`, `insertAdjacentHTML`, inline `style=""`, or `.style.*` mutations.
 * - ZERO `localStorage`, `sessionStorage`, `IndexedDB`, `window.prompt`, `window.confirm`,
 *   `fetch`, `Date.now()`, or inline passphrase inputs.
 * - Renders protection badges strictly from `device.is_post_quantum` (boolean) without
 *   exposing raw key bytes or low-level cryptographic algorithm identifiers.
 */

import { createNavIcon } from "./icons.ts";
import {
  formatDpopError,
  formatStory3SecurityError,
  formatStory4SecurityError,
  isDpopDeviceRevokedError,
  isDpopError,
  isForbiddenError,
  isIdentityVerificationError,
  isSessionEndedError,
  isTotpStepUpError,
  isVaultLockedError,
  isWorkspaceIntegrityError,
  parseIpcError,
  type AccountDevicesDto,
  type AccountDeviceSummaryDto,
  type ApprovePairedDeviceRequest,
  type ApprovePairedDeviceResponseDto,
  type ListAccountDevicesRequest,
  type RevokeAccountDeviceRequest,
  type RevokeAccountDeviceResponseDto,
  type SessionStateDto,
} from "./ipc.ts";
import {
  isJitAuthCancelledError,
  JitAuthCancelledError,
  type JitAuthActionOptions,
  type ToastTone,
} from "./jitAuth.ts";

export interface DevicesSettingsPanelDeps {
  listAccountDevices: (
    request: ListAccountDevicesRequest,
  ) => Promise<AccountDevicesDto>;
  revokeAccountDevice: (
    request: RevokeAccountDeviceRequest,
  ) => Promise<RevokeAccountDeviceResponseDto>;
  approvePairedDevice?: (
    request: ApprovePairedDeviceRequest,
  ) => Promise<ApprovePairedDeviceResponseDto>;
  requestRootPassphrase?: (actionContext: string) => Promise<string>;
  runWithJitAuth: <T>(
    options: JitAuthActionOptions,
    actionFn: () => Promise<T>,
  ) => Promise<T>;
  getSession: () => SessionStateDto | null;
  getDeviceId: () => string | undefined;
  getExpectedSessionId: () => string | undefined;
  isDisplayProtectionBlocked?: () => boolean;
  resolveWorkspaceLabel: (workspaceId: string) => string;
  onStateChanged: () => void;
  onToast: (message: string, tone?: ToastTone) => void;
  onVerificationAlert?: (code: string) => void;
  onSelfDeviceRevoked: (
    result: RevokeAccountDeviceResponseDto,
  ) => void | Promise<void>;
  onDeviceRevoked?: (
    result: RevokeAccountDeviceResponseDto,
  ) => void | Promise<void>;
  onDeviceApproved?: (
    result: ApprovePairedDeviceResponseDto,
  ) => void | Promise<void>;
  onRefreshAffectedWorkspaces: (
    workspaceIds: string[],
    focusWorkspaceId?: string,
  ) => void;
  onSessionEnded?: () => void;
  cancelJitPrompt?: (reason: string) => void;
}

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

const UTC_DATE_FORMATTER = new Intl.DateTimeFormat("en-US", {
  year: "numeric",
  month: "short",
  day: "numeric",
  timeZone: "UTC",
});

export function formatDeviceDate(iso: string | null | undefined): string {
  if (!iso || typeof iso !== "string") {
    return "Unknown date";
  }
  const parsedMs = Date.parse(iso);
  if (Number.isNaN(parsedMs)) {
    return "Unknown date";
  }
  return UTC_DATE_FORMATTER.format(new Date(parsedMs));
}

export function isDeviceActive(
  device: Pick<AccountDeviceSummaryDto, "status">,
): boolean {
  return device.status.trim().toLowerCase() === "active";
}

export function isDevicePendingApproval(
  device: Pick<AccountDeviceSummaryDto, "status">,
): boolean {
  return device.status.trim().toLowerCase() === "pending_approval";
}

function deviceStatusSortRank(
  device: Pick<AccountDeviceSummaryDto, "status">,
): number {
  if (isDevicePendingApproval(device)) {
    return 0;
  }
  if (isDeviceActive(device)) {
    return 1;
  }
  return 2;
}

export function sortAccountDevices(
  devices: readonly AccountDeviceSummaryDto[],
): AccountDeviceSummaryDto[] {
  return [...devices].sort((a, b) => {
    const aRank = deviceStatusSortRank(a);
    const bRank = deviceStatusSortRank(b);
    if (aRank !== bRank) {
      return aRank - bRank;
    }
    if (a.is_current_device !== b.is_current_device) {
      return a.is_current_device ? -1 : 1;
    }
    const aTime = Date.parse(a.enrolled_at);
    const bTime = Date.parse(b.enrolled_at);
    const aValid = !Number.isNaN(aTime);
    const bValid = !Number.isNaN(bTime);
    if (aValid && bValid && aTime !== bTime) {
      return bTime - aTime;
    }
    return a.device_id.localeCompare(b.device_id);
  });
}

export function formatFriendlyDeviceError(
  err: unknown,
  action: "list" | "revoke" | "approve",
): string {
  if (isDpopError(err)) {
    return formatDpopError(err);
  }
  const parsed = parseIpcError(err);
  if (action === "revoke" && parsed?.code === "SIGNED_AUTHORITY_REQUIRED") {
    return "Enter your account identity passphrase to confirm removing this device.";
  }
  const story3Msg = formatStory3SecurityError(err);
  if (story3Msg) {
    return story3Msg;
  }
  const story4Msg = formatStory4SecurityError(err);
  if (story4Msg) {
    return story4Msg;
  }
  if (isForbiddenError(err)) {
    if (action === "approve") {
      return "You don't have permission to approve this device.";
    }
    return action === "revoke"
      ? "You don't have permission to remove this device."
      : "You don't have permission to view enrolled devices.";
  }
  if (parsed) {
    if (
      (action === "approve" || action === "revoke") &&
      parsed.code === "crypto_error"
    ) {
      return "Incorrect account identity passphrase. Please try again.";
    }
    if (
      (action === "approve" || action === "revoke") &&
      parsed.code === "config_error"
    ) {
      return "Your account identity key was not found on this device.";
    }
    if (parsed.code === "TOTP_ENROLLMENT_REQUIRED") {
      return action === "approve"
        ? "Two-factor authentication must be set up on your account before approving a device."
        : "Two-factor authentication must be set up on your account before removing a device.";
    }
    if (isTotpStepUpError(err)) {
      return action === "approve"
        ? "Two-factor verification is required to approve a new device."
        : "Two-factor verification is required to remove a device.";
    }
    if (isVaultLockedError(err)) {
      return action === "approve"
        ? "Unlock Veil to approve a new device for your account."
        : "Unlock Veil to remove a device from your account.";
    }
    if (isSessionEndedError(err)) {
      return "Your session has ended. Please sign in again to manage devices.";
    }
    if (parsed.status === 429) {
      return "Too many requests. Please wait a moment and try again.";
    }
    if (parsed.code === "transport_error" || parsed.code === "storage_error") {
      return "Unable to reach the Veil server right now. Check your connection and try again.";
    }
    if (
      parsed.status === 404 ||
      parsed.code === "not_found" ||
      parsed.code === "NOT_FOUND"
    ) {
      return "That device could no longer be found. Refresh the device list and try again.";
    }
    if (parsed.code === "security_policy_violation") {
      return "This action was blocked by your workspace security policy.";
    }
  }
  if (action === "list") {
    return "Unable to load enrolled devices right now. Please try again.";
  }
  if (action === "approve") {
    return "Unable to approve this device right now. Please try again.";
  }
  return "Unable to remove this device right now. Please try again.";
}

export class DevicesSettingsPanelController {
  private readonly deps: DevicesSettingsPanelDeps;
  private devices: AccountDeviceSummaryDto[] | null = null;
  private currentDeviceId: string | null = null;
  private loading = false;
  private loadError: string | null = null;
  private actionError: string | null = null;
  private confirmingDeviceId: string | null = null;
  private revokingDeviceId: string | null = null;
  private approvingDeviceId: string | null = null;
  private submittingApprovalDeviceId: string | null = null;
  private pairingCodeDraft = "";
  private affectedStaleWorkspaceIds: string[] = [];
  private panelGeneration = 0;
  private loadGeneration = 0;
  private activeJitRequests = 0;
  private loadedForSessionId: string | null = null;

  constructor(deps: DevicesSettingsPanelDeps) {
    this.deps = deps;
  }

  isBusy(): boolean {
    return (
      this.loading ||
      this.revokingDeviceId !== null ||
      this.submittingApprovalDeviceId !== null
    );
  }

  /**
   * Returns `true` strictly while a mutating device revocation is in flight.
   * Read-only `list_account_devices` loads must NOT trap the user inside Settings (M-6).
   */
  isRevoking(): boolean {
    return this.revokingDeviceId !== null;
  }

  /**
   * Returns `true` strictly while a mutating paired-device approval is in flight.
   */
  isApproving(): boolean {
    return this.submittingApprovalDeviceId !== null;
  }

  isConfirmingRemoval(): boolean {
    return this.confirmingDeviceId !== null;
  }

  isConfirmingApproval(): boolean {
    return this.approvingDeviceId !== null;
  }

  getDevices(): AccountDeviceSummaryDto[] | null {
    return this.devices ? [...this.devices] : null;
  }

  getCurrentDeviceId(): string | null {
    return this.currentDeviceId;
  }

  getAffectedStaleWorkspaceIds(): string[] {
    return [...this.affectedStaleWorkspaceIds];
  }

  markWorkspaceKeysRefreshed(workspaceId: string): void {
    const next = this.affectedStaleWorkspaceIds.filter(
      (id) => id !== workspaceId,
    );
    if (next.length !== this.affectedStaleWorkspaceIds.length) {
      this.affectedStaleWorkspaceIds = next;
      this.deps.onStateChanged();
    }
  }

  cancelConfirmation(): boolean {
    if (this.confirmingDeviceId === null && this.approvingDeviceId === null) {
      return false;
    }
    this.confirmingDeviceId = null;
    this.approvingDeviceId = null;
    this.pairingCodeDraft = "";
    this.actionError = null;
    this.deps.onStateChanged();
    return true;
  }

  private isCurrentGeneration(generation: number): boolean {
    return this.panelGeneration === generation;
  }

  private isCurrentLoad(generation: number, loadGen: number): boolean {
    return (
      this.panelGeneration === generation && this.loadGeneration === loadGen
    );
  }

  private async runOwnedJitAuth<T>(
    options: JitAuthActionOptions,
    actionFn: () => Promise<T>,
  ): Promise<T> {
    this.activeJitRequests += 1;
    try {
      return await this.deps.runWithJitAuth(options, actionFn);
    } finally {
      this.activeJitRequests = Math.max(0, this.activeJitRequests - 1);
    }
  }

  async activate(): Promise<void> {
    const session = this.deps.getSession();
    if (!session || session.status !== "authenticated") {
      return;
    }
    if (this.deps.isDisplayProtectionBlocked?.()) {
      return;
    }
    if (this.isBusy()) {
      return;
    }
    const sessionId = session.session_id ?? null;
    if (
      this.devices !== null &&
      sessionId !== null &&
      this.loadedForSessionId === sessionId
    ) {
      return;
    }
    await this.loadDevices();
  }

  async refresh(): Promise<void> {
    if (this.isBusy()) {
      return;
    }
    this.actionError = null;
    this.loadError = null;
    await this.loadDevices();
  }

  teardown(
    reason = "devices_panel_closed",
    options?: { preserveAffectedWorkspaces?: boolean },
  ): void {
    if (this.activeJitRequests > 0) {
      this.deps.cancelJitPrompt?.(reason);
    }
    this.panelGeneration += 1;
    this.loadGeneration += 1;
    this.loading = false;
    this.revokingDeviceId = null;
    this.confirmingDeviceId = null;
    this.approvingDeviceId = null;
    this.submittingApprovalDeviceId = null;
    this.pairingCodeDraft = "";
    this.actionError = null;
    this.loadError = null;
    this.loadedForSessionId = null;

    if (!options?.preserveAffectedWorkspaces) {
      this.devices = null;
      this.currentDeviceId = null;
      this.affectedStaleWorkspaceIds = [];
    }
  }

  private async loadDevices(): Promise<void> {
    const session = this.deps.getSession();
    if (!session || session.status !== "authenticated") {
      return;
    }
    if (this.deps.isDisplayProtectionBlocked?.()) {
      return;
    }

    const generation = this.panelGeneration;
    const loadGen = ++this.loadGeneration;
    const expectedSessionId = this.deps.getExpectedSessionId();
    this.loading = true;
    this.loadError = null;
    this.deps.onStateChanged();

    try {
      const response = await this.deps.listAccountDevices({
        expected_session_id: expectedSessionId ?? null,
      });
      if (!this.isCurrentLoad(generation, loadGen)) {
        return;
      }
      if (this.deps.isDisplayProtectionBlocked?.()) {
        this.teardown("display_protection_blocked");
        this.deps.onStateChanged();
        return;
      }
      if (
        expectedSessionId !== undefined &&
        this.deps.getExpectedSessionId() !== expectedSessionId
      ) {
        this.teardown("session_changed");
        this.deps.onSessionEnded?.();
        return;
      }

      this.currentDeviceId = response.current_device_id;
      this.devices = sortAccountDevices(response.devices ?? []);
      if (
        this.confirmingDeviceId !== null &&
        !this.devices.some(
          (d) => d.device_id === this.confirmingDeviceId && isDeviceActive(d),
        )
      ) {
        this.confirmingDeviceId = null;
      }
      if (
        this.approvingDeviceId !== null &&
        !this.devices.some(
          (d) =>
            d.device_id === this.approvingDeviceId && isDevicePendingApproval(d),
        )
      ) {
        this.approvingDeviceId = null;
        this.pairingCodeDraft = "";
      }
      this.loadedForSessionId = expectedSessionId ?? null;
      this.loading = false;
      this.loadError = null;
      this.deps.onStateChanged();
    } catch (err) {
      if (!this.isCurrentLoad(generation, loadGen)) {
        return;
      }
      this.loading = false;
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.teardown(
          isDpopDeviceRevokedError(err) ? "dpop_device_revoked" : "session_ended",
        );
        this.deps.onSessionEnded?.();
        return;
      }
      if (isWorkspaceIntegrityError(err) || isIdentityVerificationError(err)) {
        const alertCode = parseIpcError(err)?.code;
        if (alertCode) {
          this.deps.onVerificationAlert?.(alertCode);
        }
      }
      this.loadError = formatFriendlyDeviceError(err, "list");
      this.deps.onStateChanged();
    }
  }

  requestRemoveConfirmation(deviceId: string): void {
    if (this.isBusy()) {
      return;
    }
    this.approvingDeviceId = null;
    this.pairingCodeDraft = "";
    this.confirmingDeviceId = deviceId;
    this.actionError = null;
    this.deps.onStateChanged();
  }

  requestApproveConfirmation(deviceId: string): void {
    if (this.isBusy()) {
      return;
    }
    this.confirmingDeviceId = null;
    this.approvingDeviceId = deviceId;
    this.pairingCodeDraft = "";
    this.actionError = null;
    this.deps.onStateChanged();
  }

  setPairingCodeDraft(value: string): void {
    this.pairingCodeDraft = value;
  }

  async confirmApproveDevice(
    deviceId: string,
    sasCodeOverride?: string,
  ): Promise<boolean> {
    const session = this.deps.getSession();
    if (!session || session.status !== "authenticated" || this.isBusy()) {
      return false;
    }
    if (
      !this.deps.approvePairedDevice ||
      !this.deps.requestRootPassphrase
    ) {
      this.actionError =
        "Device approval is not available in this configuration.";
      this.deps.onStateChanged();
      return false;
    }
    if (this.deps.isDisplayProtectionBlocked?.()) {
      this.teardown("display_protection_blocked");
      this.deps.onStateChanged();
      return false;
    }

    const code = (sasCodeOverride ?? this.pairingCodeDraft).trim();
    if (code.length === 0) {
      this.actionError =
        "Enter the verification code shown on your new device before approving.";
      this.deps.onStateChanged();
      return false;
    }

    const generation = this.panelGeneration;
    const expectedSessionId = this.deps.getExpectedSessionId();
    const callerDeviceId = this.deps.getDeviceId();
    const approveFn = this.deps.approvePairedDevice;
    const requestRootPassphraseFn = this.deps.requestRootPassphrase;

    this.submittingApprovalDeviceId = deviceId;
    this.actionError = null;
    this.deps.onStateChanged();

    try {
      const response = await this.runOwnedJitAuth(
        {
          actionContext: "approve a new device for your account",
          requiresVault: true,
          requiresStepUp: true,
          deviceId: callerDeviceId,
        },
        async () => {
          if (!this.isCurrentGeneration(generation)) {
            throw new JitAuthCancelledError("stale_generation");
          }
          if (this.deps.isDisplayProtectionBlocked?.()) {
            this.teardown("display_protection_blocked");
            this.deps.onStateChanged();
            throw new JitAuthCancelledError("display_protection_blocked");
          }
          if (
            expectedSessionId !== undefined &&
            this.deps.getExpectedSessionId() !== expectedSessionId
          ) {
            this.teardown("session_changed");
            this.deps.onSessionEnded?.();
            throw new JitAuthCancelledError("session_changed");
          }
          const rootPassphrase = await requestRootPassphraseFn(
            "approve this new device",
          );
          if (!this.isCurrentGeneration(generation)) {
            throw new JitAuthCancelledError("stale_generation");
          }
          if (this.deps.isDisplayProtectionBlocked?.()) {
            this.teardown("display_protection_blocked");
            this.deps.onStateChanged();
            throw new JitAuthCancelledError("display_protection_blocked");
          }
          if (
            expectedSessionId !== undefined &&
            this.deps.getExpectedSessionId() !== expectedSessionId
          ) {
            this.teardown("session_changed");
            this.deps.onSessionEnded?.();
            throw new JitAuthCancelledError("session_changed");
          }
          return approveFn({
            device_id: deviceId,
            expected_sas_digest: code,
            root_passphrase: rootPassphrase,
            caller_device_id: callerDeviceId ?? null,
            expected_session_id: expectedSessionId ?? null,
          });
        },
      );
      if (!this.isCurrentGeneration(generation)) {
        return false;
      }
      if (this.deps.isDisplayProtectionBlocked?.()) {
        this.teardown("display_protection_blocked");
        this.deps.onStateChanged();
        return false;
      }
      if (
        expectedSessionId !== undefined &&
        this.deps.getExpectedSessionId() !== expectedSessionId
      ) {
        this.teardown("session_changed");
        this.deps.onSessionEnded?.();
        return false;
      }

      this.approvingDeviceId = null;
      this.pairingCodeDraft = "";
      this.actionError = null;
      this.deps.onToast("Device approved and added to your account.", "success");
      this.deps.onStateChanged();

      try {
        try {
          await this.deps.onDeviceApproved?.(response);
        } catch {
          // Best-effort secondary hook must not overwrite approval success.
        }
      } finally {
        if (this.isCurrentGeneration(generation)) {
          this.submittingApprovalDeviceId = null;
        }
      }
      if (!this.isCurrentGeneration(generation)) {
        return true;
      }
      this.deps.onStateChanged();
      if (!this.isBusy()) {
        await this.loadDevices();
      }
      return true;
    } catch (err) {
      if (!this.isCurrentGeneration(generation)) {
        return false;
      }
      this.submittingApprovalDeviceId = null;
      if (this.deps.isDisplayProtectionBlocked?.()) {
        this.teardown("display_protection_blocked");
        this.deps.onStateChanged();
        return false;
      }
      if (
        expectedSessionId !== undefined &&
        this.deps.getExpectedSessionId() !== expectedSessionId
      ) {
        this.teardown("session_changed");
        this.deps.onSessionEnded?.();
        return false;
      }
      if (isJitAuthCancelledError(err)) {
        this.deps.onStateChanged();
        return false;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.teardown(
          isDpopDeviceRevokedError(err) ? "dpop_device_revoked" : "session_ended",
        );
        this.deps.onSessionEnded?.();
        return false;
      }
      if (isWorkspaceIntegrityError(err) || isIdentityVerificationError(err)) {
        const alertCode = parseIpcError(err)?.code;
        if (alertCode) {
          this.deps.onVerificationAlert?.(alertCode);
        }
      }
      this.actionError = formatFriendlyDeviceError(err, "approve");
      this.deps.onStateChanged();
      return false;
    }
  }

  async confirmRemoveDevice(deviceId: string): Promise<boolean> {
    const session = this.deps.getSession();
    if (!session || session.status !== "authenticated" || this.isBusy()) {
      return false;
    }
    if (this.deps.isDisplayProtectionBlocked?.()) {
      this.teardown("display_protection_blocked");
      this.deps.onStateChanged();
      return false;
    }

    const generation = this.panelGeneration;
    const expectedSessionId = this.deps.getExpectedSessionId();
    const callerDeviceId = this.deps.getDeviceId();

    const targetDevice = this.devices?.find((d) => d.device_id === deviceId);
    const requestRootPassphraseFn =
      (targetDevice?.roster_verified === true ||
        (this.devices?.some((d) => d.roster_verified === true) ?? false)) &&
      typeof this.deps.requestRootPassphrase === "function"
        ? this.deps.requestRootPassphrase
        : undefined;

    this.revokingDeviceId = deviceId;
    this.actionError = null;
    this.deps.onStateChanged();

    try {
      const response = await this.runOwnedJitAuth(
        {
          actionContext: "remove a device from your account",
          requiresVault: true,
          requiresStepUp: true,
          deviceId: callerDeviceId,
        },
        async () => {
          if (!this.isCurrentGeneration(generation)) {
            throw new JitAuthCancelledError("stale_generation");
          }
          if (this.deps.isDisplayProtectionBlocked?.()) {
            this.teardown("display_protection_blocked");
            this.deps.onStateChanged();
            throw new JitAuthCancelledError("display_protection_blocked");
          }
          if (
            expectedSessionId !== undefined &&
            this.deps.getExpectedSessionId() !== expectedSessionId
          ) {
            this.teardown("session_changed");
            this.deps.onSessionEnded?.();
            throw new JitAuthCancelledError("session_changed");
          }
          if (requestRootPassphraseFn) {
            const rootPassphrase = await requestRootPassphraseFn(
              "remove this device from your account",
            );
            if (!this.isCurrentGeneration(generation)) {
              throw new JitAuthCancelledError("stale_generation");
            }
            if (this.deps.isDisplayProtectionBlocked?.()) {
              this.teardown("display_protection_blocked");
              this.deps.onStateChanged();
              throw new JitAuthCancelledError("display_protection_blocked");
            }
            if (
              expectedSessionId !== undefined &&
              this.deps.getExpectedSessionId() !== expectedSessionId
            ) {
              this.teardown("session_changed");
              this.deps.onSessionEnded?.();
              throw new JitAuthCancelledError("session_changed");
            }
            return this.deps.revokeAccountDevice({
              device_id: deviceId,
              root_passphrase: rootPassphrase,
              expected_session_id: expectedSessionId ?? null,
            });
          }
          try {
            return await this.deps.revokeAccountDevice({
              device_id: deviceId,
              expected_session_id: expectedSessionId ?? null,
            });
          } catch (revokeErr) {
            const parsedRevokeErr = parseIpcError(revokeErr);
            if (
              parsedRevokeErr?.code === "SIGNED_AUTHORITY_REQUIRED" &&
              typeof this.deps.requestRootPassphrase === "function"
            ) {
              const rootPassphrase = await this.deps.requestRootPassphrase(
                "remove this device from your account",
              );
              if (!this.isCurrentGeneration(generation)) {
                throw new JitAuthCancelledError("stale_generation");
              }
              if (this.deps.isDisplayProtectionBlocked?.()) {
                this.teardown("display_protection_blocked");
                this.deps.onStateChanged();
                throw new JitAuthCancelledError("display_protection_blocked");
              }
              if (
                expectedSessionId !== undefined &&
                this.deps.getExpectedSessionId() !== expectedSessionId
              ) {
                this.teardown("session_changed");
                this.deps.onSessionEnded?.();
                throw new JitAuthCancelledError("session_changed");
              }
              return this.deps.revokeAccountDevice({
                device_id: deviceId,
                root_passphrase: rootPassphrase,
                expected_session_id: expectedSessionId ?? null,
              });
            }
            throw revokeErr;
          }
        },
      );
      if (!this.isCurrentGeneration(generation)) {
        return false;
      }

      // Handle self-revocation first: backend may already have locked/purged the local session.
      if (response.revoked_current_device) {
        this.teardown("self_device_revoked");
        await this.deps.onSelfDeviceRevoked(response);
        return true;
      }

      if (this.deps.isDisplayProtectionBlocked?.()) {
        this.teardown("display_protection_blocked");
        this.deps.onStateChanged();
        return false;
      }
      if (
        expectedSessionId !== undefined &&
        this.deps.getExpectedSessionId() !== expectedSessionId
      ) {
        this.teardown("session_changed");
        this.deps.onSessionEnded?.();
        return false;
      }

      this.confirmingDeviceId = null;
      this.actionError = null;

      const affectedIds = response.affected_stale_workspace_ids ?? [];
      if (affectedIds.length > 0) {
        const merged = [...this.affectedStaleWorkspaceIds];
        for (const wsId of affectedIds) {
          if (wsId && !merged.includes(wsId)) {
            merged.push(wsId);
          }
        }
        this.affectedStaleWorkspaceIds = merged;
        this.deps.onToast(
          "Device removed. Refresh affected workspace keys to resume new uploads and shared edits.",
          "warning",
        );
      } else {
        this.deps.onToast("Device removed from your account.", "success");
      }

      this.deps.onStateChanged();
      try {
        try {
          await this.deps.onDeviceRevoked?.(response);
        } catch {
          // Best-effort secondary workspace refresh error must not overwrite
          // revocation success or skip reloading the enrolled device list (M-8).
        }
      } finally {
        if (this.isCurrentGeneration(generation)) {
          this.revokingDeviceId = null;
        }
      }
      if (!this.isCurrentGeneration(generation)) {
        return true;
      }
      this.deps.onStateChanged();
      if (!this.isBusy()) {
        await this.loadDevices();
      }
      return true;
    } catch (err) {
      if (!this.isCurrentGeneration(generation)) {
        return false;
      }
      this.revokingDeviceId = null;
      if (this.deps.isDisplayProtectionBlocked?.()) {
        this.teardown("display_protection_blocked");
        this.deps.onStateChanged();
        return false;
      }
      if (
        expectedSessionId !== undefined &&
        this.deps.getExpectedSessionId() !== expectedSessionId
      ) {
        this.teardown("session_changed");
        this.deps.onSessionEnded?.();
        return false;
      }
      if (isJitAuthCancelledError(err)) {
        this.deps.onStateChanged();
        return false;
      }
      if (isSessionEndedError(err) || isDpopDeviceRevokedError(err)) {
        this.teardown(
          isDpopDeviceRevokedError(err) ? "dpop_device_revoked" : "session_ended",
        );
        this.deps.onSessionEnded?.();
        return false;
      }
      if (isWorkspaceIntegrityError(err) || isIdentityVerificationError(err)) {
        const alertCode = parseIpcError(err)?.code;
        if (alertCode) {
          this.deps.onVerificationAlert?.(alertCode);
        }
      }
      this.actionError = formatFriendlyDeviceError(err, "revoke");
      this.deps.onStateChanged();
      return false;
    }
  }

  renderPanel(): HTMLElement {
    const section = el("div", "devices-panel");
    section.setAttribute("data-devices-panel", "true");

    // Header
    const header = el("div", "devices-panel-header");
    const headingGroup = el("div", "devices-panel-heading");
    headingGroup.appendChild(
      el("h3", "hub-modal-subtitle devices-panel-title", "Enrolled Devices"),
    );
    headingGroup.appendChild(
      el(
        "p",
        "section-meta devices-panel-subtitle",
        "Devices authorized to access your Veil workspaces.",
      ),
    );
    header.appendChild(headingGroup);

    const refreshBtn = el(
      "button",
      "btn btn-secondary btn-sm",
      this.loading ? "Refreshing…" : "Refresh",
    );
    refreshBtn.type = "button";
    refreshBtn.disabled = this.isBusy();
    refreshBtn.setAttribute("data-devices-action", "refresh");
    refreshBtn.addEventListener("click", () => {
      void this.refresh();
    });
    header.appendChild(refreshBtn);
    section.appendChild(header);

    // Post-revocation affected workspaces CTA
    if (this.affectedStaleWorkspaceIds.length > 0) {
      const staleBox = el("div", "devices-stale-callout");
      staleBox.setAttribute("role", "status");
      staleBox.setAttribute("data-devices-stale-workspaces", "true");

      const staleHeader = el("div", "devices-stale-header");
      staleHeader.appendChild(createNavIcon("alert", "devices-stale-icon"));
      staleHeader.appendChild(
        el(
          "p",
          "devices-stale-text",
          "Shared workspaces used by the removed device have paused new uploads and shared edits until encryption keys are refreshed.",
        ),
      );
      staleBox.appendChild(staleHeader);

      const wsList = el("ul", "devices-stale-list");
      for (const wsId of this.affectedStaleWorkspaceIds) {
        const wsItem = el("li", "devices-stale-item");
        wsItem.setAttribute("data-stale-workspace-id", wsId);
        wsItem.appendChild(
          el("span", "devices-stale-ws-name", this.deps.resolveWorkspaceLabel(wsId)),
        );
        if (this.affectedStaleWorkspaceIds.length > 1) {
          const singleBtn = el(
            "button",
            "btn btn-secondary btn-sm",
            "Refresh Keys",
          );
          singleBtn.type = "button";
          singleBtn.disabled = this.isBusy();
          singleBtn.setAttribute("data-devices-refresh-workspace", wsId);
          singleBtn.addEventListener("click", () => {
            this.deps.onRefreshAffectedWorkspaces(
              [...this.affectedStaleWorkspaceIds],
              wsId,
            );
          });
          wsItem.appendChild(singleBtn);
        }
        wsList.appendChild(wsItem);
      }
      staleBox.appendChild(wsList);

      const ctaRow = el("div", "devices-stale-actions");
      const refreshAffectedBtn = el(
        "button",
        "btn btn-primary btn-sm",
        "Refresh Affected Workspaces",
      );
      refreshAffectedBtn.type = "button";
      refreshAffectedBtn.disabled = this.isBusy();
      refreshAffectedBtn.setAttribute(
        "data-devices-action",
        "refresh-affected-workspaces",
      );
      refreshAffectedBtn.addEventListener("click", () => {
        const firstId = this.affectedStaleWorkspaceIds[0];
        this.deps.onRefreshAffectedWorkspaces(
          [...this.affectedStaleWorkspaceIds],
          firstId,
        );
      });
      ctaRow.appendChild(refreshAffectedBtn);
      staleBox.appendChild(ctaRow);
      section.appendChild(staleBox);
    }

    // Inline revocation error
    if (this.actionError) {
      const errBox = el("div", "jit-inline-error devices-action-error");
      errBox.setAttribute("role", "alert");
      errBox.setAttribute("data-devices-error", "true");
      errBox.textContent = this.actionError;
      section.appendChild(errBox);
    }

    // Body states
    if (this.loading && this.devices === null) {
      const loadingEl = el("div", "devices-loading-state");
      loadingEl.setAttribute("role", "status");
      loadingEl.setAttribute("data-devices-loading", "true");
      loadingEl.textContent = "Loading enrolled devices…";
      section.appendChild(loadingEl);
      return section;
    }

    if (this.devices === null && this.loadError !== null) {
      const loadErrEl = el("div", "jit-inline-error devices-load-error");
      loadErrEl.setAttribute("role", "alert");
      loadErrEl.setAttribute("data-devices-load-error", "true");
      loadErrEl.appendChild(
        el("span", "devices-load-error-text", this.loadError),
      );
      const retryBtn = el("button", "btn btn-secondary btn-sm", "Try again");
      retryBtn.type = "button";
      retryBtn.disabled = this.isBusy();
      retryBtn.setAttribute("data-devices-action", "retry");
      retryBtn.addEventListener("click", () => {
        void this.refresh();
      });
      loadErrEl.appendChild(retryBtn);
      section.appendChild(loadErrEl);
      return section;
    }

    if (this.deps.isDisplayProtectionBlocked?.()) {
      const blockedEl = el(
        "p",
        "devices-empty-state",
        "Device management is paused while screen capture protection is unavailable.",
      );
      blockedEl.setAttribute("data-devices-display-blocked", "true");
      section.appendChild(blockedEl);
      return section;
    }

    if (this.devices === null) {
      const idleEl = el(
        "p",
        "devices-empty-state",
        "Sign in to view and manage enrolled devices.",
      );
      section.appendChild(idleEl);
      return section;
    }

    if (this.devices.length === 0) {
      const emptyEl = el(
        "p",
        "devices-empty-state",
        "No enrolled devices found for this account.",
      );
      emptyEl.setAttribute("data-devices-empty", "true");
      section.appendChild(emptyEl);
      return section;
    }

    if (this.loadError) {
      const softErr = el("div", "jit-inline-error devices-load-error");
      softErr.setAttribute("role", "alert");
      softErr.setAttribute("data-devices-load-error", "true");
      softErr.appendChild(el("span", "devices-load-error-text", this.loadError));
      const retryBtn = el("button", "btn btn-secondary btn-sm", "Try again");
      retryBtn.type = "button";
      retryBtn.disabled = this.isBusy();
      retryBtn.setAttribute("data-devices-action", "retry");
      retryBtn.addEventListener("click", () => {
        void this.refresh();
      });
      softErr.appendChild(retryBtn);
      section.appendChild(softErr);
    }

    const list = el("ul", "devices-list");
    list.setAttribute("data-devices-list", "true");

    for (const device of this.devices) {
      const pending = isDevicePendingApproval(device);
      const active = isDeviceActive(device);
      const isConfirming = this.confirmingDeviceId === device.device_id;
      const isRevokingThis = this.revokingDeviceId === device.device_id;
      const isApprovingPanel = this.approvingDeviceId === device.device_id;
      const isSubmittingApprovalThis =
        this.submittingApprovalDeviceId === device.device_id;

      const rowClass = pending
        ? "devices-row devices-row-pending"
        : active
          ? "devices-row"
          : "devices-row devices-row-removed";
      const row = el("li", rowClass);
      row.setAttribute("data-device-id", device.device_id);
      row.setAttribute(
        "data-device-status",
        pending ? "pending_approval" : active ? "active" : "removed",
      );

      const topRow = el("div", "devices-row-main");

      const info = el("div", "devices-row-info");
      const titleLine = el("div", "devices-row-title-line");
      const displayName =
        device.label?.trim() ||
        (device.is_current_device ? "This device" : "Enrolled device");
      titleLine.appendChild(el("span", "devices-row-name", displayName));

      const badges = el("div", "devices-badges");
      const protectionBadge = el(
        "span",
        device.is_post_quantum
          ? "devices-badge devices-badge-pq"
          : "devices-badge devices-badge-legacy",
        device.is_post_quantum ? "Post-Quantum Protected" : "Legacy",
      );
      protectionBadge.setAttribute(
        "data-device-protection",
        device.is_post_quantum ? "post-quantum" : "legacy",
      );
      badges.appendChild(protectionBadge);

      if (active && device.roster_verified === true) {
        const verifiedBadge = el(
          "span",
          "devices-badge devices-badge-verified",
          "Verified",
        );
        verifiedBadge.setAttribute("data-device-roster-verified", "true");
        badges.appendChild(verifiedBadge);
      }

      if (device.is_current_device) {
        const currentBadge = el(
          "span",
          "devices-badge devices-badge-current",
          "This Device",
        );
        currentBadge.setAttribute("data-device-current", "true");
        badges.appendChild(currentBadge);
      }

      const statusBadge = el(
        "span",
        pending
          ? "devices-badge devices-badge-pending"
          : active
            ? "devices-badge devices-badge-active"
            : "devices-badge devices-badge-removed",
        pending ? "Pending approval" : active ? "Active" : "Removed",
      );
      badges.appendChild(statusBadge);
      titleLine.appendChild(badges);
      info.appendChild(titleLine);

      const metaParts = [`Enrolled ${formatDeviceDate(device.enrolled_at)}`];
      if (!active && !pending && device.revoked_at) {
        metaParts.push(`Removed ${formatDeviceDate(device.revoked_at)}`);
      }
      info.appendChild(el("p", "devices-row-meta", metaParts.join(" · ")));
      topRow.appendChild(info);

      if (pending) {
        const approveBtn = el(
          "button",
          "btn btn-primary btn-sm devices-approve-btn",
          "Approve",
        );
        approveBtn.type = "button";
        approveBtn.disabled = this.isBusy() || isApprovingPanel;
        approveBtn.setAttribute("data-devices-action", "approve");
        approveBtn.setAttribute("data-device-id", device.device_id);
        approveBtn.addEventListener("click", () => {
          this.requestApproveConfirmation(device.device_id);
        });
        topRow.appendChild(approveBtn);
      } else if (active) {
        const removeBtn = el(
          "button",
          "btn btn-secondary btn-sm devices-remove-btn",
          "Remove Device",
        );
        removeBtn.type = "button";
        removeBtn.disabled = this.isBusy() || isConfirming;
        removeBtn.setAttribute("data-devices-action", "remove");
        removeBtn.setAttribute("data-device-id", device.device_id);
        removeBtn.addEventListener("click", () => {
          this.requestRemoveConfirmation(device.device_id);
        });
        topRow.appendChild(removeBtn);
      }

      row.appendChild(topRow);

      if (pending && isApprovingPanel) {
        const approveBox = el("div", "devices-approve-box");
        approveBox.setAttribute("role", "region");
        approveBox.setAttribute("aria-label", `Approve ${displayName}`);
        approveBox.setAttribute("data-devices-approve-panel", device.device_id);

        approveBox.appendChild(
          el(
            "p",
            "devices-approve-help",
            "Compare the verification code shown on your new device, then enter it below to authorize this device.",
          ),
        );

        const codeField = el("label", "field devices-approve-field");
        codeField.appendChild(el("span", "field-label", "Verification code"));
        const codeInput = el("input", "field-input devices-pairing-input");
        codeInput.type = "text";
        codeInput.name = "device_verification_code";
        codeInput.placeholder = "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX";
        codeInput.autocomplete = "off";
        codeInput.value = this.pairingCodeDraft;
        codeInput.disabled = this.isBusy();
        codeInput.setAttribute("aria-label", "Verification code");
        codeInput.setAttribute("data-devices-pairing-code", "true");
        codeInput.addEventListener("input", () => {
          this.pairingCodeDraft = codeInput.value;
        });
        codeField.appendChild(codeInput);
        approveBox.appendChild(codeField);

        const approveActions = el("div", "devices-confirm-actions");
        const cancelApproveBtn = el(
          "button",
          "btn btn-secondary btn-sm",
          "Cancel",
        );
        cancelApproveBtn.type = "button";
        cancelApproveBtn.disabled = this.isBusy();
        cancelApproveBtn.setAttribute("data-devices-action", "cancel-approve");
        cancelApproveBtn.addEventListener("click", () => {
          this.cancelConfirmation();
        });

        const confirmApproveBtn = el(
          "button",
          "btn btn-primary btn-sm",
          isSubmittingApprovalThis ? "Approving…" : "Approve Device",
        );
        confirmApproveBtn.type = "button";
        confirmApproveBtn.disabled = this.isBusy();
        confirmApproveBtn.setAttribute("data-devices-action", "confirm-approve");
        confirmApproveBtn.setAttribute("data-device-id", device.device_id);
        confirmApproveBtn.addEventListener("click", () => {
          void this.confirmApproveDevice(device.device_id, codeInput.value);
        });

        approveActions.appendChild(cancelApproveBtn);
        approveActions.appendChild(confirmApproveBtn);
        approveBox.appendChild(approveActions);
        row.appendChild(approveBox);
      }

      if (active && isConfirming) {
        const confirmBox = el("div", "devices-confirm-box");
        confirmBox.setAttribute("role", "region");
        confirmBox.setAttribute("aria-label", `Confirm removing ${displayName}`);
        confirmBox.setAttribute("data-devices-confirm", device.device_id);

        confirmBox.appendChild(
          el(
            "p",
            "devices-confirm-warning",
            "Removing this device revokes its access immediately. Shared workspaces where this device was active will pause new uploads and shared edits until a workspace admin refreshes encryption keys.",
          ),
        );

        if (device.is_current_device) {
          const selfWarn = el(
            "p",
            "devices-confirm-self-warning",
            "This is your current device. Removing it will immediately sign you out and lock Veil on this computer.",
          );
          selfWarn.setAttribute("data-devices-self-warning", "true");
          confirmBox.appendChild(selfWarn);
        }

        const confirmActions = el("div", "devices-confirm-actions");
        const cancelBtn = el("button", "btn btn-secondary btn-sm", "Cancel");
        cancelBtn.type = "button";
        cancelBtn.disabled = this.isBusy();
        cancelBtn.setAttribute("data-devices-action", "cancel-remove");
        cancelBtn.addEventListener("click", () => {
          this.cancelConfirmation();
        });

        const confirmBtn = el(
          "button",
          "btn btn-danger btn-sm",
          isRevokingThis ? "Removing…" : "Remove Device",
        );
        confirmBtn.type = "button";
        confirmBtn.disabled = this.isBusy();
        confirmBtn.setAttribute("data-devices-action", "confirm-remove");
        confirmBtn.setAttribute("data-device-id", device.device_id);
        confirmBtn.addEventListener("click", () => {
          void this.confirmRemoveDevice(device.device_id);
        });

        confirmActions.appendChild(cancelBtn);
        confirmActions.appendChild(confirmBtn);
        confirmBox.appendChild(confirmActions);
        row.appendChild(confirmBox);
      }

      list.appendChild(row);
    }

    section.appendChild(list);
    return section;
  }
}
