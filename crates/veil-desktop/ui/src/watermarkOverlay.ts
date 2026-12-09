/**
 * Tamper-resistant tiled diagonal `<canvas>` dynamic watermark overlay for both
 * editable document viewports (#36) and view-only PDF/image viewports (#40/#41).
 *
 * Security & CSP Invariants (Issue #44; HLR §6, §7):
 * - Strict CSP (`style-src 'self'`): ZERO `<style>` tags, ZERO `style="..."`
 *   attributes, and ZERO `element.style.*` mutations. All styling comes from
 *   `watermarkOverlay.css` classes and `<canvas>` HTML `width`/`height` attributes.
 * - Live ISO-8601 UTC timestamps advance strictly via `performance.now()` monotonic
 *   deltas anchored to Rust/server `spec.server_time_utc_ms` (NEVER `Date.now()`).
 * - `pointer-events: none` and `user-select: none` keep editing and pan/zoom unblocked.
 * - `MutationObserver` + periodic computed-style/geometry integrity checks detect
 *   DOM removal, reordering, class/attribute/style tampering, or canvas collapse,
 *   self-healing immediately and failing closed (hiding document content) if
 *   tampering persists or restoration fails.
 */

import type { WatermarkSpecDto } from "./watermarkIpc.ts";

const CLASS_HOST = "veil-watermark-host";
const CLASS_LAYER = "veil-watermark-layer";
const CLASS_CANVAS = "veil-watermark-canvas";
const CLASS_TAMPER_LOCKED = "veil-watermark-tamper-locked";
const CLASS_FAIL_CLOSED_BANNER = "veil-watermark-fail-closed-banner";
const CLASS_FAIL_CLOSED_TITLE = "veil-watermark-fail-closed-title";
const CLASS_FAIL_CLOSED_DETAIL = "veil-watermark-fail-closed-detail";

const MIN_LAYER_Z_INDEX = 2147483647;
const MIN_ELEMENT_OPACITY = 0.85;
const TICK_INTERVAL_MS = 1000;
const TAMPER_WINDOW_MS = 5000;
const MAX_TAMPER_EVENTS_IN_WINDOW = 3;
const DIAGONAL_RADIANS = (-30 * Math.PI) / 180;
const FALLBACK_IP_LABEL = "ip-unavailable";

const FORBIDDEN_TAMPER_ATTRS = ["style", "hidden", "inert"] as const;
const DEFAULT_FAIL_CLOSED_TITLE =
  "Document Access Restricted — Watermark Required";

export interface AttachWatermarkOptions {
  initialFailClosedReason?: string;
  initialFailClosedTitle?: string;
  onFailClosed?: (reason: string) => void;
}

export interface WatermarkController {
  updateSpec(spec: WatermarkSpecDto): void;
  refresh(): void;
  verifyIntegrity(): boolean;
  isFailClosed(): boolean;
  getFailClosedReason(): string | null;
  destroy(): void;
}

/**
 * Advances an authoritative server UTC millisecond baseline strictly using
 * monotonic `performance.now()` elapsed deltas (immune to local clock skew).
 */
export function computeMonotonicUtcMs(
  serverTimeUtcMs: number,
  anchorPerfNow: number,
  currentPerfNow: number,
): number {
  if (!Number.isFinite(serverTimeUtcMs)) {
    return Number.NaN;
  }
  if (!Number.isFinite(anchorPerfNow) || !Number.isFinite(currentPerfNow)) {
    return serverTimeUtcMs;
  }
  const rawDelta = currentPerfNow - anchorPerfNow;
  const deltaMs = Number.isFinite(rawDelta) ? Math.max(0, Math.floor(rawDelta)) : 0;
  return serverTimeUtcMs + deltaMs;
}

/**
 * Formats an epoch millisecond timestamp as canonical ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
 */
export function formatUtcTimestampIso8601(epochMs: number): string {
  if (!Number.isFinite(epochMs)) {
    return "1970-01-01T00:00:00Z";
  }
  const date = new Date(epochMs);
  if (Number.isNaN(date.getTime())) {
    return "1970-01-01T00:00:00Z";
  }
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function sanitizeWatermarkSegment(raw: string, maxLen = 80): string {
  const collapsed = raw.replace(/[\u0000-\u001F\u007F]+/g, " ").trim();
  if (collapsed.length <= maxLen) {
    return collapsed;
  }
  return `${collapsed.slice(0, maxLen - 1)}…`;
}

/**
 * Builds the non-empty diagonal watermark text lines from a Rust-verified
 * `WatermarkSpecDto` and the current monotonic ISO-8601 UTC timestamp.
 */
export function buildWatermarkLines(
  spec: WatermarkSpecDto,
  currentUtcIso: string,
): string[] {
  const username = sanitizeWatermarkSegment(spec.username);
  const userId = sanitizeWatermarkSegment(spec.user_id);
  const identity =
    username.length > 0 && userId.length > 0
      ? `${username} (${userId})`
      : username || userId || "verified-user";
  const clientIp =
    sanitizeWatermarkSegment(spec.client_ip || spec.observed_client_ip || "") ||
    FALLBACK_IP_LABEL;
  const line1 = `${identity} · IP ${clientIp}`;

  const policyLabel = spec.watermark_label
    ? sanitizeWatermarkSegment(spec.watermark_label)
    : "";
  const modeTag = spec.access_mode === "view_only" ? "VIEW-ONLY" : "EDITABLE";
  const line2 =
    policyLabel.length > 0
      ? `${policyLabel} · ${currentUtcIso}`
      : `${modeTag} · ${currentUtcIso}`;

  return [line1, line2];
}

function createFailClosedBanner(
  reason: string,
  titleText = DEFAULT_FAIL_CLOSED_TITLE,
): HTMLDivElement {
  const banner = document.createElement("div");
  banner.className = CLASS_FAIL_CLOSED_BANNER;
  banner.setAttribute("role", "alert");

  const title = document.createElement("p");
  title.className = CLASS_FAIL_CLOSED_TITLE;
  title.textContent = titleText;

  const detail = document.createElement("p");
  detail.className = CLASS_FAIL_CLOSED_DETAIL;
  detail.textContent = reason;

  banner.appendChild(title);
  banner.appendChild(detail);
  return banner;
}

function hasForbiddenTamperAttributes(el: HTMLElement): boolean {
  for (const attr of FORBIDDEN_TAMPER_ATTRS) {
    if (el.hasAttribute(attr)) {
      return true;
    }
  }
  return false;
}

function stripForbiddenTamperAttributes(el: HTMLElement): void {
  for (const attr of FORBIDDEN_TAMPER_ATTRS) {
    if (el.hasAttribute(attr)) {
      el.removeAttribute(attr);
    }
  }
}

function readCssProperty(
  cs: CSSStyleDeclaration,
  camelProp: string,
  kebabProp: string,
): string {
  const direct = (cs as unknown as Record<string, unknown>)[camelProp];
  if (typeof direct === "string" && direct.length > 0) {
    return direct.trim();
  }
  if (typeof cs.getPropertyValue === "function") {
    return cs.getPropertyValue(kebabProp).trim();
  }
  return "";
}

function checkComputedStylesIntact(
  viewportEl: HTMLElement,
  layerEl: HTMLElement,
  canvasEl: HTMLCanvasElement,
): boolean {
  if (typeof window === "undefined" || typeof window.getComputedStyle !== "function") {
    return true;
  }

  const viewportStyle = window.getComputedStyle(viewportEl);
  if (viewportStyle.position === "static") {
    return false;
  }

  const layerStyle = window.getComputedStyle(layerEl);
  const canvasStyle = window.getComputedStyle(canvasEl);

  for (const cs of [layerStyle, canvasStyle]) {
    if (cs.display === "none") {
      return false;
    }
    if (cs.visibility !== "" && cs.visibility !== "visible") {
      return false;
    }
    if (cs.opacity !== "") {
      const parsedOpacity = Number.parseFloat(cs.opacity);
      if (Number.isNaN(parsedOpacity) || parsedOpacity < MIN_ELEMENT_OPACITY) {
        return false;
      }
    }
    if (cs.pointerEvents !== "" && cs.pointerEvents !== "none") {
      return false;
    }
    if (cs.filter !== "" && cs.filter !== "none") {
      return false;
    }
    if (cs.clipPath !== "" && cs.clipPath !== "none") {
      return false;
    }
    if (cs.transform !== "" && cs.transform !== "none") {
      return false;
    }

    const contentVisibility = readCssProperty(cs, "contentVisibility", "content-visibility");
    if (contentVisibility === "hidden" || contentVisibility === "auto") {
      return false;
    }

    const scale = readCssProperty(cs, "scale", "scale");
    if (
      scale !== "" &&
      scale !== "none" &&
      scale !== "1" &&
      scale !== "1 1" &&
      scale !== "1 1 1"
    ) {
      return false;
    }

    const translate = readCssProperty(cs, "translate", "translate");
    if (
      translate !== "" &&
      translate !== "none" &&
      translate !== "0px" &&
      translate !== "0px 0px" &&
      translate !== "0px 0px 0px"
    ) {
      return false;
    }

    const maskImage = readCssProperty(cs, "maskImage", "mask-image");
    if (maskImage !== "" && maskImage !== "none") {
      return false;
    }

    const webkitMaskImage = readCssProperty(cs, "webkitMaskImage", "-webkit-mask-image");
    if (webkitMaskImage !== "" && webkitMaskImage !== "none") {
      return false;
    }

    const clip = readCssProperty(cs, "clip", "clip");
    if (clip !== "" && clip !== "auto") {
      return false;
    }

    const rotate = readCssProperty(cs, "rotate", "rotate");
    if (
      rotate !== "" &&
      rotate !== "none" &&
      rotate !== "0deg" &&
      rotate !== "0rad" &&
      rotate !== "0turn"
    ) {
      return false;
    }

    const backfaceVisibility = readCssProperty(
      cs,
      "backfaceVisibility",
      "backface-visibility",
    );
    if (backfaceVisibility === "hidden") {
      return false;
    }

    for (const [camel, kebab] of [
      ["paddingTop", "padding-top"],
      ["paddingRight", "padding-right"],
      ["paddingBottom", "padding-bottom"],
      ["paddingLeft", "padding-left"],
      ["borderTopWidth", "border-top-width"],
      ["borderRightWidth", "border-right-width"],
      ["borderBottomWidth", "border-bottom-width"],
      ["borderLeftWidth", "border-left-width"],
    ] as const) {
      const boxVal = readCssProperty(cs, camel, kebab);
      if (boxVal !== "" && boxVal !== "0px") {
        return false;
      }
    }
  }

  const objectFit = readCssProperty(canvasStyle, "objectFit", "object-fit");
  if (objectFit !== "" && objectFit !== "fill") {
    return false;
  }

  const objectPosition = readCssProperty(canvasStyle, "objectPosition", "object-position");
  if (
    objectPosition !== "" &&
    objectPosition !== "50% 50%" &&
    objectPosition !== "0% 0%" &&
    objectPosition !== "0px 0px"
  ) {
    return false;
  }

  if (layerStyle.position !== "" && layerStyle.position !== "absolute") {
    return false;
  }

  if (canvasStyle.position !== "" && canvasStyle.position !== "absolute") {
    return false;
  }

  if (layerStyle.zIndex !== "") {
    if (layerStyle.zIndex === "auto") {
      return false;
    }
    const zVal = Number.parseInt(layerStyle.zIndex, 10);
    if (Number.isNaN(zVal) || zVal < MIN_LAYER_Z_INDEX) {
      return false;
    }
  }

  return true;
}

function clearAndZeroCanvas(canvas: HTMLCanvasElement): void {
  const ctx = canvas.getContext("2d");
  if (ctx && (canvas.width > 0 || canvas.height > 0)) {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
  }
  if (canvas.width !== 0) {
    canvas.width = 0;
  }
  if (canvas.height !== 0) {
    canvas.height = 0;
  }
}

/**
 * Attaches a live, tamper-resistant diagonal tiled `<canvas>` watermark overlay
 * to `viewportEl`, suitable for both editable and view-only document viewports.
 */
export function attachWatermarkOverlay(
  viewportEl: HTMLElement,
  initialSpec: WatermarkSpecDto,
  options?: AttachWatermarkOptions,
): WatermarkController {
  let currentSpec: WatermarkSpecDto = { ...initialSpec };
  let anchorPerfNow = performance.now();
  let destroyed = false;
  let failClosed = false;
  let failClosedReason = "";
  const failClosedTitle =
    options?.initialFailClosedTitle?.trim() || DEFAULT_FAIL_CLOSED_TITLE;
  let selfMutating = false;
  const tamperTimestamps: number[] = [];

  let layerEl: HTMLDivElement = document.createElement("div");
  layerEl.className = CLASS_LAYER;
  layerEl.setAttribute("aria-hidden", "true");

  let canvasEl: HTMLCanvasElement = document.createElement("canvas");
  canvasEl.className = CLASS_CANVAS;
  canvasEl.setAttribute("aria-hidden", "true");
  layerEl.appendChild(canvasEl);

  let failClosedBannerEl: HTMLDivElement | null = null;
  let mutationObserver: MutationObserver | null = null;

  function withSelfMutation(fn: () => void): void {
    const prev = selfMutating;
    selfMutating = true;
    try {
      fn();
    } finally {
      if (!prev) {
        mutationObserver?.takeRecords();
      }
      selfMutating = prev;
    }
  }

  function currentDimensions(): { width: number; height: number } {
    return {
      width: viewportEl.clientWidth,
      height: viewportEl.clientHeight,
    };
  }

  function getSpecViolation(spec: WatermarkSpecDto, nowUtcMs: number): string | null {
    if (spec.watermark_required && !spec.server_verified) {
      return "A verified watermark is required before this document can be viewed.";
    }
    if (spec.watermark_required && !Number.isFinite(spec.server_time_utc_ms)) {
      return "Unable to verify the server timestamp required for this document's watermark.";
    }
    const claimExpiresMs = Date.parse(spec.claim_expires_at);
    if (spec.watermark_required && !Number.isFinite(claimExpiresMs)) {
      return "Unable to verify the access expiration for this document.";
    }
    if (Number.isFinite(nowUtcMs) && Number.isFinite(claimExpiresMs) && nowUtcMs >= claimExpiresMs) {
      return "Your access to this document has expired. Reopen it to verify access again.";
    }
    return null;
  }

  function enforceSpecValidityOrFailClosed(): boolean {
    const nowUtcMs = computeMonotonicUtcMs(
      currentSpec.server_time_utc_ms,
      anchorPerfNow,
      performance.now(),
    );
    const violation = getSpecViolation(currentSpec, nowUtcMs);
    if (violation) {
      enterFailClosed(violation);
      return false;
    }
    return true;
  }

  function drawWatermark(): boolean {
    if (destroyed || failClosed) {
      return !failClosed;
    }
    if (!enforceSpecValidityOrFailClosed()) {
      return false;
    }

    const { width: cssWidth, height: cssHeight } = currentDimensions();
    if (cssWidth <= 0 || cssHeight <= 0) {
      return true;
    }

    const dpr = Math.min(Math.max(window.devicePixelRatio || 1, 1), 3);
    const targetWidth = Math.max(1, Math.round(cssWidth * dpr));
    const targetHeight = Math.max(1, Math.round(cssHeight * dpr));

    if (canvasEl.width !== targetWidth || canvasEl.height !== targetHeight) {
      withSelfMutation(() => {
        if (canvasEl.width !== targetWidth) {
          canvasEl.width = targetWidth;
        }
        if (canvasEl.height !== targetHeight) {
          canvasEl.height = targetHeight;
        }
      });
    }

    const ctx = canvasEl.getContext("2d");
    if (!ctx) {
      return false;
    }

    const nowUtcMs = computeMonotonicUtcMs(
      currentSpec.server_time_utc_ms,
      anchorPerfNow,
      performance.now(),
    );
    const violation = getSpecViolation(currentSpec, nowUtcMs);
    if (violation) {
      enterFailClosed(violation);
      return false;
    }
    const utcIso = formatUtcTimestampIso8601(nowUtcMs);
    const lines = buildWatermarkLines(currentSpec, utcIso);
    const primaryLine = lines[0] ?? "Veil Verified Session";
    const secondaryLine = lines[1] ?? utcIso;

    ctx.save();
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, canvasEl.width, canvasEl.height);
    ctx.scale(dpr, dpr);

    ctx.font = '600 13px -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace';
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";

    const maxTextWidth = Math.max(
      ctx.measureText(primaryLine).width,
      ctx.measureText(secondaryLine).width,
    );
    const stepX = Math.max(240, Math.ceil(maxTextWidth + 68));
    const stepY = 128;

    ctx.translate(cssWidth / 2, cssHeight / 2);
    ctx.rotate(DIAGONAL_RADIANS);

    const span = Math.ceil(Math.hypot(cssWidth, cssHeight) * 0.75) + stepX;

    let rowIdx = 0;
    for (let y = -span; y <= span; y += stepY) {
      const rowOffset = rowIdx % 2 === 0 ? 0 : Math.floor(stepX / 2);
      for (let x = -span - rowOffset; x <= span + rowOffset; x += stepX) {
        // Dual-contrast stroke + fill keeps watermark legible on both light and dark viewports.
        ctx.lineWidth = 2.2;
        ctx.strokeStyle = "rgba(15, 23, 42, 0.22)";
        ctx.fillStyle = "rgba(226, 232, 240, 0.24)";

        ctx.strokeText(primaryLine, x, y - 9);
        ctx.fillText(primaryLine, x, y - 9);

        ctx.strokeText(secondaryLine, x, y + 9);
        ctx.fillText(secondaryLine, x, y + 9);
      }
      rowIdx += 1;
    }

    ctx.restore();
    return true;
  }

  function isFailClosedStateIntact(): boolean {
    if (
      !viewportEl.classList.contains(CLASS_HOST) ||
      !viewportEl.classList.contains(CLASS_TAMPER_LOCKED)
    ) {
      return false;
    }
    if (hasForbiddenTamperAttributes(viewportEl)) {
      return false;
    }
    if (layerEl.isConnected || layerEl.parentElement === viewportEl) {
      return false;
    }
    if (
      !failClosedBannerEl ||
      (viewportEl.isConnected && !failClosedBannerEl.isConnected) ||
      failClosedBannerEl.parentElement !== viewportEl ||
      viewportEl.lastElementChild !== failClosedBannerEl
    ) {
      return false;
    }
    if (
      failClosedBannerEl.className !== CLASS_FAIL_CLOSED_BANNER ||
      failClosedBannerEl.getAttribute("role") !== "alert" ||
      failClosedBannerEl.children.length !== 2
    ) {
      return false;
    }
    if (hasForbiddenTamperAttributes(failClosedBannerEl)) {
      return false;
    }
    return true;
  }

  function ensureFailClosedBanner(): void {
    withSelfMutation(() => {
      if (!viewportEl.classList.contains(CLASS_HOST)) {
        viewportEl.classList.add(CLASS_HOST);
      }
      if (!viewportEl.classList.contains(CLASS_TAMPER_LOCKED)) {
        viewportEl.classList.add(CLASS_TAMPER_LOCKED);
      }
      stripForbiddenTamperAttributes(viewportEl);
      if (layerEl.parentElement === viewportEl) {
        viewportEl.removeChild(layerEl);
      }
      if (!failClosedBannerEl || failClosedBannerEl.children.length !== 2) {
        if (failClosedBannerEl && failClosedBannerEl.parentElement === viewportEl) {
          viewportEl.removeChild(failClosedBannerEl);
        }
        failClosedBannerEl = createFailClosedBanner(
          failClosedReason ||
            "Watermark tampering was detected. Document access has been locked.",
          failClosedTitle,
        );
      }
      stripForbiddenTamperAttributes(failClosedBannerEl);
      if (failClosedBannerEl.className !== CLASS_FAIL_CLOSED_BANNER) {
        failClosedBannerEl.className = CLASS_FAIL_CLOSED_BANNER;
      }
      if (failClosedBannerEl.getAttribute("role") !== "alert") {
        failClosedBannerEl.setAttribute("role", "alert");
      }
      if (
        failClosedBannerEl.parentElement !== viewportEl ||
        viewportEl.lastElementChild !== failClosedBannerEl
      ) {
        viewportEl.appendChild(failClosedBannerEl);
      }
    });
  }

  function enterFailClosed(reason: string): void {
    if (destroyed) {
      return;
    }
    const wasFailClosed = failClosed;
    failClosed = true;
    failClosedReason = reason;
    withSelfMutation(() => {
      clearAndZeroCanvas(canvasEl);
      if (layerEl.parentElement === viewportEl) {
        viewportEl.removeChild(layerEl);
      }
    });
    ensureFailClosedBanner();
    if (!wasFailClosed) {
      options?.onFailClosed?.(failClosedReason);
    }
  }

  function checkDomStyleAndGeometryIntact(): boolean {
    if (destroyed) {
      return false;
    }
    if (failClosed) {
      return false;
    }
    if (!viewportEl.classList.contains(CLASS_HOST)) {
      return false;
    }
    if (!layerEl.isConnected || layerEl.parentElement !== viewportEl) {
      return false;
    }
    if (viewportEl.lastElementChild !== layerEl) {
      return false;
    }
    if (layerEl.className !== CLASS_LAYER || layerEl.getAttribute("aria-hidden") !== "true") {
      return false;
    }
    if (hasForbiddenTamperAttributes(layerEl)) {
      return false;
    }
    if (
      !canvasEl.isConnected ||
      canvasEl.parentElement !== layerEl ||
      layerEl.children.length !== 1 ||
      layerEl.firstElementChild !== canvasEl ||
      layerEl.lastElementChild !== canvasEl
    ) {
      return false;
    }
    if (canvasEl.className !== CLASS_CANVAS || canvasEl.getAttribute("aria-hidden") !== "true") {
      return false;
    }
    if (hasForbiddenTamperAttributes(canvasEl)) {
      return false;
    }
    if (viewportEl.isConnected && !checkComputedStylesIntact(viewportEl, layerEl, canvasEl)) {
      return false;
    }

    if (viewportEl.isConnected) {
      // `position: absolute; inset: 0;` anchors the overlay to viewportEl's padding box.
      const vpRect = viewportEl.getBoundingClientRect();
      const padLeft = vpRect.left + viewportEl.clientLeft;
      const padTop = vpRect.top + viewportEl.clientTop;
      const padWidth = viewportEl.clientWidth;
      const padHeight = viewportEl.clientHeight;
      if (padWidth > 0 && padHeight > 0) {
        const layerRect = layerEl.getBoundingClientRect();
        const canvasRect = canvasEl.getBoundingClientRect();
        for (const rect of [layerRect, canvasRect]) {
          if (
            Math.abs(rect.left - padLeft) > 2 ||
            Math.abs(rect.top - padTop) > 2 ||
            rect.width < padWidth * 0.9 - 2 ||
            rect.width > padWidth + 2 ||
            rect.height < padHeight * 0.9 - 2 ||
            rect.height > padHeight + 2
          ) {
            return false;
          }
        }
      }
    }

    return true;
  }

  function checkCanvasBackingStoreIntact(): boolean {
    const { width: cssWidth, height: cssHeight } = currentDimensions();
    if (cssWidth > 0 && cssHeight > 0) {
      if (
        canvasEl.width < Math.floor(cssWidth * 0.9) ||
        canvasEl.height < Math.floor(cssHeight * 0.9)
      ) {
        return false;
      }
    }

    return true;
  }

  function checkIntegrityInternal(): boolean {
    return checkDomStyleAndGeometryIntact() && checkCanvasBackingStoreIntact();
  }

  function restoreOverlay(): boolean {
    let drewOk = false;
    withSelfMutation(() => {
      if (!viewportEl.classList.contains(CLASS_HOST)) {
        viewportEl.classList.add(CLASS_HOST);
      }
      if (!layerEl || layerEl.tagName !== "DIV") {
        layerEl = document.createElement("div");
      }
      stripForbiddenTamperAttributes(layerEl);
      if (layerEl.className !== CLASS_LAYER) {
        layerEl.className = CLASS_LAYER;
      }
      if (layerEl.getAttribute("aria-hidden") !== "true") {
        layerEl.setAttribute("aria-hidden", "true");
      }

      const needsFreshCanvas =
        !canvasEl ||
        canvasEl.tagName !== "CANVAS" ||
        canvasEl.parentElement !== layerEl ||
        canvasEl.getContext("2d") === null;
      if (needsFreshCanvas) {
        canvasEl = document.createElement("canvas");
      }
      stripForbiddenTamperAttributes(canvasEl);
      if (canvasEl.className !== CLASS_CANVAS) {
        canvasEl.className = CLASS_CANVAS;
      }
      if (canvasEl.getAttribute("aria-hidden") !== "true") {
        canvasEl.setAttribute("aria-hidden", "true");
      }

      if (
        layerEl.children.length !== 1 ||
        layerEl.firstElementChild !== canvasEl ||
        layerEl.lastElementChild !== canvasEl
      ) {
        layerEl.replaceChildren(canvasEl);
      }

      if (layerEl.parentElement !== viewportEl || viewportEl.lastElementChild !== layerEl) {
        viewportEl.appendChild(layerEl);
      }
    });

    drewOk = drawWatermark();
    return drewOk;
  }

  function handleTamper(reason: string): void {
    if (destroyed) {
      return;
    }
    if (failClosed) {
      if (!isFailClosedStateIntact()) {
        ensureFailClosedBanner();
      }
      return;
    }

    const now = performance.now();
    tamperTimestamps.push(now);
    while (tamperTimestamps.length > 0 && now - (tamperTimestamps[0] ?? 0) > TAMPER_WINDOW_MS) {
      tamperTimestamps.shift();
    }

    const restored = restoreOverlay();
    const intactAfterRestore = !failClosed && restored && checkIntegrityInternal();

    if (!intactAfterRestore || tamperTimestamps.length >= MAX_TAMPER_EVENTS_IN_WINDOW) {
      if (!failClosed) {
        enterFailClosed(
          `Watermark integrity check failed (${reason}). Document display has been locked.`,
        );
      }
    }
  }

  // Initial mount: immediately engage fail-closed guard if requested, or validate spec
  // (mandatory server verification, finite UTC baseline, and valid/unexpired claim).
  const initialFailClosedReason = options?.initialFailClosedReason?.trim();
  if (initialFailClosedReason) {
    enterFailClosed(initialFailClosedReason);
  } else if (enforceSpecValidityOrFailClosed()) {
    const mounted = restoreOverlay();
    if (!mounted && !failClosed) {
      enterFailClosed(
        "Unable to initialize the document watermark. Display has been blocked.",
      );
    }
  }

  mutationObserver = new MutationObserver((records) => {
    if (destroyed || selfMutating) {
      return;
    }
    if (failClosed) {
      if (!isFailClosedStateIntact()) {
        ensureFailClosedBanner();
      }
      return;
    }

    const overlayAttributeTamper = records.some(
      (record) =>
        record.type === "attributes" &&
        (record.target === layerEl || record.target === canvasEl),
    );
    if (overlayAttributeTamper) {
      handleTamper("overlay_attribute_tamper");
      return;
    }

    const overlayChildListTamper = records.some(
      (record) => record.type === "childList" && record.target === layerEl,
    );
    if (overlayChildListTamper) {
      handleTamper("overlay_childlist_tamper");
      return;
    }

    const benignLayoutResizeMutation =
      records.length > 0 &&
      records.every(
        (record) =>
          (record.type === "attributes" &&
            record.target === viewportEl &&
            record.attributeName === "class") ||
          (record.type === "attributes" &&
            record.target !== viewportEl &&
            record.target !== layerEl &&
            record.target !== canvasEl) ||
          (record.type === "childList" &&
            record.target !== layerEl &&
            record.target !== canvasEl),
      );

    if (
      benignLayoutResizeMutation &&
      viewportEl.classList.contains(CLASS_HOST) &&
      !hasForbiddenTamperAttributes(viewportEl) &&
      checkDomStyleAndGeometryIntact() &&
      !checkCanvasBackingStoreIntact()
    ) {
      // A legitimate class- or descendant-driven layout resize on viewportEl fired
      // MutationObserver before ResizeObserver could resize the canvas backing store.
      withSelfMutation(() => {
        drawWatermark();
      });
      if (!failClosed && !checkIntegrityInternal()) {
        handleTamper("dom_mutation");
      }
      return;
    }

    const relevant = records.some((record) => {
      if (record.type === "childList") {
        return true;
      }
      const target = record.target;
      return target === viewportEl || target === layerEl || target === canvasEl;
    });

    if (relevant && !checkIntegrityInternal()) {
      handleTamper("dom_mutation");
    }
  });

  mutationObserver.observe(viewportEl, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["class", "style", "hidden", "inert", "width", "height", "aria-hidden", "role"],
  });

  let resizeObserver: ResizeObserver | null = null;
  if (typeof ResizeObserver !== "undefined") {
    resizeObserver = new ResizeObserver(() => {
      if (destroyed || failClosed) {
        return;
      }
      if (!drawWatermark() && !failClosed) {
        handleTamper("resize_redraw_failed");
      }
    });
    resizeObserver.observe(viewportEl);
  }

  const intervalId = window.setInterval(() => {
    if (destroyed) {
      return;
    }
    if (failClosed) {
      if (!isFailClosedStateIntact()) {
        ensureFailClosedBanner();
      }
      return;
    }
    if (!enforceSpecValidityOrFailClosed()) {
      return;
    }
    if (!checkDomStyleAndGeometryIntact()) {
      handleTamper("periodic_integrity_check");
      return;
    }
    const drewOk = drawWatermark();
    if (!failClosed && (!drewOk || !checkIntegrityInternal())) {
      handleTamper(
        drewOk ? "periodic_integrity_check" : "periodic_redraw_failed",
      );
    }
  }, TICK_INTERVAL_MS);

  return {
    updateSpec(nextSpec: WatermarkSpecDto): void {
      if (destroyed) {
        return;
      }
      if (failClosed) {
        if (!isFailClosedStateIntact()) {
          ensureFailClosedBanner();
        }
        return;
      }
      currentSpec = { ...nextSpec };
      anchorPerfNow = performance.now();
      if (!enforceSpecValidityOrFailClosed()) {
        return;
      }
      if (!failClosed) {
        if (!checkIntegrityInternal()) {
          handleTamper("spec_update_integrity_check");
        } else {
          drawWatermark();
        }
      }
    },

    refresh(): void {
      if (destroyed) {
        return;
      }
      if (failClosed) {
        if (!isFailClosedStateIntact()) {
          ensureFailClosedBanner();
        }
        return;
      }
      if (!enforceSpecValidityOrFailClosed()) {
        return;
      }
      if (!checkDomStyleAndGeometryIntact()) {
        handleTamper("manual_refresh_integrity_check");
        return;
      }
      const drewOk = drawWatermark();
      if (!failClosed && (!drewOk || !checkIntegrityInternal())) {
        handleTamper("manual_refresh_integrity_check");
      }
    },

    verifyIntegrity(): boolean {
      if (destroyed || failClosed) {
        return false;
      }
      if (!enforceSpecValidityOrFailClosed()) {
        return false;
      }
      const ok = checkIntegrityInternal();
      if (!ok) {
        handleTamper("explicit_verify_integrity");
      }
      return !failClosed && checkIntegrityInternal();
    },

    isFailClosed(): boolean {
      return failClosed;
    },

    getFailClosedReason(): string | null {
      return failClosed ? failClosedReason : null;
    },

    destroy(): void {
      if (destroyed) {
        return;
      }
      destroyed = true;
      window.clearInterval(intervalId);
      mutationObserver?.disconnect();
      mutationObserver = null;
      if (resizeObserver) {
        resizeObserver.disconnect();
        resizeObserver = null;
      }
      withSelfMutation(() => {
        clearAndZeroCanvas(canvasEl);
        if (layerEl.parentElement === viewportEl) {
          viewportEl.removeChild(layerEl);
        }
        if (failClosedBannerEl && failClosedBannerEl.parentElement === viewportEl) {
          viewportEl.removeChild(failClosedBannerEl);
        }
        failClosedBannerEl = null;
        viewportEl.classList.remove(CLASS_HOST, CLASS_TAMPER_LOCKED);
      });
    },
  };
}

/**
 * Mounts an actively guarded fail-closed overlay controller onto `viewportEl`
 * when no verified `WatermarkSpecDto` is available yet (or a tamper lock must
 * survive incidental UI re-renders), ensuring `MutationObserver` and periodic
 * checks continuously defend `.veil-watermark-tamper-locked` and its banner.
 */
export function attachFailClosedGuard(
  viewportEl: HTMLElement,
  reason: string,
  title?: string,
): WatermarkController {
  const placeholderSpec: WatermarkSpecDto = {
    document_session_id: "",
    workspace_id: "",
    resource_id: "",
    claim_id: "",
    access_mode: "view_only",
    watermark_required: true,
    user_id: "",
    username: "",
    session_id: "",
    client_ip: FALLBACK_IP_LABEL,
    server_time_utc: "",
    server_time_utc_ms: Number.NaN,
    opened_at: "",
    claim_expires_at: "",
    server_verified: false,
  };
  return attachWatermarkOverlay(viewportEl, placeholderSpec, {
    initialFailClosedReason:
      reason.trim() ||
      "Document display is blocked until watermark verification completes.",
    initialFailClosedTitle: title,
  });
}
