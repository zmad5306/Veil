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

import "./watermarkOverlay.css";
import type { WatermarkSpecDto } from "./watermarkIpc";

const CLASS_HOST = "veil-watermark-host";
const CLASS_LAYER = "veil-watermark-layer";
const CLASS_CANVAS = "veil-watermark-canvas";
const CLASS_TAMPER_LOCKED = "veil-watermark-tamper-locked";
const CLASS_FAIL_CLOSED_BANNER = "veil-watermark-fail-closed-banner";
const CLASS_FAIL_CLOSED_TITLE = "veil-watermark-fail-closed-title";
const CLASS_FAIL_CLOSED_DETAIL = "veil-watermark-fail-closed-detail";

const MIN_LAYER_Z_INDEX = 2147483640;
const MIN_ELEMENT_OPACITY = 0.85;
const TICK_INTERVAL_MS = 1000;
const TAMPER_WINDOW_MS = 5000;
const MAX_TAMPER_EVENTS_IN_WINDOW = 3;
const DIAGONAL_RADIANS = (-30 * Math.PI) / 180;
const FALLBACK_IP_LABEL = "ip-unavailable";

const FORBIDDEN_TAMPER_ATTRS = ["style", "hidden", "inert"] as const;

export interface WatermarkController {
  updateSpec(spec: WatermarkSpecDto): void;
  refresh(): void;
  verifyIntegrity(): boolean;
  isFailClosed(): boolean;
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
  const deltaMs = Math.max(0, Math.floor(currentPerfNow - anchorPerfNow));
  return serverTimeUtcMs + deltaMs;
}

/**
 * Formats an epoch millisecond timestamp as canonical ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
 */
export function formatUtcTimestampIso8601(epochMs: number): string {
  const date = new Date(epochMs);
  if (Number.isNaN(date.getTime())) {
    return "1970-01-01T00:00:00Z";
  }
  const iso = date.toISOString();
  return `${iso.slice(0, 19)}Z`;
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

function createFailClosedBanner(reason: string): HTMLDivElement {
  const banner = document.createElement("div");
  banner.className = CLASS_FAIL_CLOSED_BANNER;
  banner.setAttribute("role", "alert");

  const title = document.createElement("p");
  title.className = CLASS_FAIL_CLOSED_TITLE;
  title.textContent = "Document Viewport Locked — Watermark Integrity Enforcement";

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

function checkComputedStylesIntact(
  layerEl: HTMLElement,
  canvasEl: HTMLCanvasElement,
): boolean {
  if (typeof window === "undefined" || typeof window.getComputedStyle !== "function") {
    return true;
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
  }

  if (layerStyle.position !== "" && layerStyle.position !== "absolute") {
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
  if (ctx) {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
  }
  canvas.width = 0;
  canvas.height = 0;
}

/**
 * Attaches a live, tamper-resistant diagonal tiled `<canvas>` watermark overlay
 * to `viewportEl`, suitable for both editable and view-only document viewports.
 */
export function attachWatermarkOverlay(
  viewportEl: HTMLElement,
  initialSpec: WatermarkSpecDto,
): WatermarkController {
  let currentSpec: WatermarkSpecDto = { ...initialSpec };
  let anchorPerfNow = performance.now();
  let destroyed = false;
  let failClosed = false;
  let failClosedReason = "";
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

  function withSelfMutation(fn: () => void): void {
    const prev = selfMutating;
    selfMutating = true;
    try {
      fn();
    } finally {
      selfMutating = prev;
    }
  }

  function currentDimensions(): { width: number; height: number } {
    const rect = viewportEl.getBoundingClientRect();
    const width = Math.max(viewportEl.clientWidth, Math.round(rect.width));
    const height = Math.max(viewportEl.clientHeight, Math.round(rect.height));
    return { width, height };
  }

  function drawWatermark(): boolean {
    if (destroyed || failClosed) {
      return !failClosed;
    }

    const { width: cssWidth, height: cssHeight } = currentDimensions();
    if (cssWidth <= 0 || cssHeight <= 0) {
      return true;
    }

    const dpr = Math.min(Math.max(window.devicePixelRatio || 1, 1), 3);
    const targetWidth = Math.max(1, Math.round(cssWidth * dpr));
    const targetHeight = Math.max(1, Math.round(cssHeight * dpr));

    withSelfMutation(() => {
      if (canvasEl.width !== targetWidth) {
        canvasEl.width = targetWidth;
      }
      if (canvasEl.height !== targetHeight) {
        canvasEl.height = targetHeight;
      }
    });

    const ctx = canvasEl.getContext("2d");
    if (!ctx) {
      return false;
    }

    const nowUtcMs = computeMonotonicUtcMs(
      currentSpec.server_time_utc_ms,
      anchorPerfNow,
      performance.now(),
    );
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

  function ensureFailClosedBanner(): void {
    withSelfMutation(() => {
      if (!viewportEl.classList.contains(CLASS_HOST)) {
        viewportEl.classList.add(CLASS_HOST);
      }
      if (!viewportEl.classList.contains(CLASS_TAMPER_LOCKED)) {
        viewportEl.classList.add(CLASS_TAMPER_LOCKED);
      }
      if (!failClosedBannerEl) {
        failClosedBannerEl = createFailClosedBanner(
          failClosedReason ||
            "Persistent watermark overlay tampering detected. Document rendering has been blocked fail-closed.",
        );
      }
      stripForbiddenTamperAttributes(failClosedBannerEl);
      failClosedBannerEl.className = CLASS_FAIL_CLOSED_BANNER;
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
    failClosed = true;
    failClosedReason = reason;
    withSelfMutation(() => {
      clearAndZeroCanvas(canvasEl);
      if (layerEl.parentElement === viewportEl) {
        viewportEl.removeChild(layerEl);
      }
    });
    ensureFailClosedBanner();
  }

  function checkIntegrityInternal(): boolean {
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
    if (viewportEl.isConnected && !checkComputedStylesIntact(layerEl, canvasEl)) {
      return false;
    }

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
      layerEl.className = CLASS_LAYER;
      layerEl.setAttribute("aria-hidden", "true");

      const needsFreshCanvas =
        !canvasEl ||
        canvasEl.tagName !== "CANVAS" ||
        canvasEl.parentElement !== layerEl ||
        canvasEl.getContext("2d") === null;
      if (needsFreshCanvas) {
        canvasEl = document.createElement("canvas");
      }
      stripForbiddenTamperAttributes(canvasEl);
      canvasEl.className = CLASS_CANVAS;
      canvasEl.setAttribute("aria-hidden", "true");

      if (layerEl.children.length !== 1 || layerEl.lastElementChild !== canvasEl) {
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
      ensureFailClosedBanner();
      return;
    }

    const now = performance.now();
    tamperTimestamps.push(now);
    while (tamperTimestamps.length > 0 && now - (tamperTimestamps[0] ?? 0) > TAMPER_WINDOW_MS) {
      tamperTimestamps.shift();
    }

    const restored = restoreOverlay();
    const intactAfterRestore = restored && checkIntegrityInternal();

    if (!intactAfterRestore || tamperTimestamps.length >= MAX_TAMPER_EVENTS_IN_WINDOW) {
      enterFailClosed(
        `Watermark integrity violation (${reason}). Document display has been locked fail-closed.`,
      );
    }
  }

  // Initial mount: fail closed immediately if policy requires a watermark but spec is unverified.
  if (currentSpec.watermark_required && !currentSpec.server_verified) {
    enterFailClosed(
      "Mandatory watermark specification was not server-verified. Document display blocked fail-closed.",
    );
  } else {
    const mounted = restoreOverlay();
    if (!mounted) {
      enterFailClosed(
        "Unable to initialize 2D watermark canvas context. Document display blocked fail-closed.",
      );
    }
  }

  const mutationObserver = new MutationObserver((records) => {
    if (destroyed || selfMutating) {
      return;
    }
    if (failClosed) {
      ensureFailClosedBanner();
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
    attributeFilter: ["class", "style", "hidden", "inert", "width", "height", "aria-hidden"],
  });

  let resizeObserver: ResizeObserver | null = null;
  if (typeof ResizeObserver !== "undefined") {
    resizeObserver = new ResizeObserver(() => {
      if (destroyed || failClosed) {
        return;
      }
      if (!drawWatermark()) {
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
      ensureFailClosedBanner();
      return;
    }
    if (!checkIntegrityInternal()) {
      handleTamper("periodic_integrity_check");
      return;
    }
    if (!drawWatermark()) {
      handleTamper("periodic_redraw_failed");
    }
  }, TICK_INTERVAL_MS);

  return {
    updateSpec(nextSpec: WatermarkSpecDto): void {
      if (destroyed) {
        return;
      }
      currentSpec = { ...nextSpec };
      anchorPerfNow = performance.now();
      if (currentSpec.watermark_required && !currentSpec.server_verified) {
        enterFailClosed(
          "Mandatory watermark update was not server-verified. Document display blocked fail-closed.",
        );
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
        ensureFailClosedBanner();
        return;
      }
      if (!checkIntegrityInternal()) {
        handleTamper("manual_refresh_integrity_check");
        return;
      }
      drawWatermark();
    },

    verifyIntegrity(): boolean {
      if (destroyed || failClosed) {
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

    destroy(): void {
      if (destroyed) {
        return;
      }
      destroyed = true;
      window.clearInterval(intervalId);
      mutationObserver.disconnect();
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
