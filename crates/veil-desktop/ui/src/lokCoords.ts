/**
 * Pure twips <-> CSS/device pixel coordinate math, visible HiDPI tile grid calculation,
 * and DOM keyboard/mouse -> LibreOffice VCL keycode/modifier translation (Story #97).
 *
 * Security & Portability Invariants:
 * - Zero DOM side effects, zero `.css` imports, zero `Date.now()`.
 * - Clamps all tile canvas dimensions to `1..=2048` px matching `veil-lok-worker` protocol bounds.
 */

import { MAX_LOK_TILE_DIMENSION_PX, type TwipRect } from "./lokIpc.ts";

export const TWIPS_PER_INCH = 1440;
export const CSS_PX_PER_INCH = 96;
export const TWIPS_PER_CSS_PX_AT_100 = TWIPS_PER_INCH / CSS_PX_PER_INCH; // 15
export const DEFAULT_TILE_SIZE_CSS_PX = 256;
export const MAX_VIEWPORT_DIMENSION_CSS_PX = 8192;
export const MAX_VISIBLE_TILES_PER_FRAME = 256;
export const MAX_SAFE_COORDINATE_TWIPS = 2_147_483_647;
export const MIN_ZOOM = 0.5;
export const MAX_ZOOM = 2.0;
export const ZOOM_STEPS: readonly number[] = [
  0.5, 0.75, 1.0, 1.25, 1.5, 1.75, 2.0,
];

// LibreOffice VCL key codes & modifier flags
export const LOK_KEY_SHIFT = 0x1000;
export const LOK_KEY_MOD1 = 0x2000; // Ctrl / Cmd
export const LOK_KEY_MOD2 = 0x4000; // Alt

export const LOK_KEY_DOWN = 1024;
export const LOK_KEY_UP = 1025;
export const LOK_KEY_LEFT = 1026;
export const LOK_KEY_RIGHT = 1027;
export const LOK_KEY_HOME = 1028;
export const LOK_KEY_END = 1029;
export const LOK_KEY_PAGEUP = 1030;
export const LOK_KEY_PAGEDOWN = 1031;

export const LOK_KEY_RETURN = 1280;
export const LOK_KEY_ESCAPE = 1281;
export const LOK_KEY_TAB = 1282;
export const LOK_KEY_BACKSPACE = 1283;
export const LOK_KEY_SPACE = 1284;
export const LOK_KEY_INSERT = 1285;
export const LOK_KEY_DELETE = 1286;

export interface DeviceRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface TileDescriptor {
  key: string;
  part: number;
  col: number;
  row: number;
  zoomBucket: number;
  tilePosXTwips: number;
  tilePosYTwips: number;
  tileWidthTwips: number;
  tileHeightTwips: number;
  canvasWidthPx: number;
  canvasHeightPx: number;
  destDeviceX: number;
  destDeviceY: number;
  rectTwips: TwipRect;
}

export interface VisibleTileGridParams {
  part: number;
  docWidthTwips: number;
  docHeightTwips: number;
  scrollXCss: number;
  scrollYCss: number;
  viewportWidthCss: number;
  viewportHeightCss: number;
  zoom: number;
  dpr: number;
  tileSizeCssPx?: number;
  overscanTiles?: number;
}

export interface KeyboardEventLike {
  key: string;
  shiftKey?: boolean;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
}

export interface MouseModifiersLike {
  shiftKey?: boolean;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
}

export function clampZoom(zoom: number): number {
  if (!Number.isFinite(zoom)) {
    return 1.0;
  }
  return Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, Math.round(zoom * 100) / 100));
}

export function clampDpr(dpr: number): number {
  if (!Number.isFinite(dpr) || dpr < 1) {
    return 1;
  }
  return Math.min(3, Math.max(1, dpr));
}

export const MIN_EFFECTIVE_DPR = 0.25;

/**
 * Clamps an effective canvas backing-store scale factor (`backingPx / cssPx`)
 * to `(0, 3]`, permitting sub-1.0 uniform downscaling when a viewport exceeds
 * `MAX_LOK_TILE_DIMENSION_PX` (`2048` px) in CSS pixels.
 */
export function clampEffectiveDpr(scale: number): number {
  if (!Number.isFinite(scale) || scale <= 0) {
    return 1;
  }
  return Math.min(3, Math.max(MIN_EFFECTIVE_DPR, scale));
}

export interface EffectiveCanvasMetrics {
  backingWidth: number;
  backingHeight: number;
  effectiveDpr: number;
}

/**
 * Computes uniform aspect-ratio-preserving `<canvas>` backing-store dimensions
 * and effective scale (`effectiveDpr = backingPx / cssPx`) bounded strictly by
 * `maxBackingDimPx` (2048 px) on both axes so HiDPI viewports wider than
 * `2048 / dpr` CSS px never distort aspect ratio, clip tiles, or offset clicks.
 */
export function computeEffectiveCanvasMetrics(
  viewportWidthCss: number,
  viewportHeightCss: number,
  rawDpr: number,
  maxBackingDimPx: number = MAX_LOK_TILE_DIMENSION_PX,
): EffectiveCanvasMetrics {
  const safeW =
    Number.isFinite(viewportWidthCss) && viewportWidthCss > 0
      ? viewportWidthCss
      : 1;
  const safeH =
    Number.isFinite(viewportHeightCss) && viewportHeightCss > 0
      ? viewportHeightCss
      : 1;
  const safeMax =
    Number.isFinite(maxBackingDimPx) && maxBackingDimPx >= 1
      ? Math.floor(maxBackingDimPx)
      : MAX_LOK_TILE_DIMENSION_PX;
  const requestedDpr = clampDpr(rawDpr);
  const uniformScale = Math.min(requestedDpr, safeMax / safeW, safeMax / safeH);
  const backingWidth = Math.max(
    1,
    Math.min(safeMax, Math.round(safeW * uniformScale)),
  );
  const backingHeight = Math.max(
    1,
    Math.min(safeMax, Math.round(safeH * uniformScale)),
  );
  const effectiveDpr =
    uniformScale > 0 && Number.isFinite(uniformScale)
      ? uniformScale
      : backingWidth / safeW;
  return {
    backingWidth,
    backingHeight,
    effectiveDpr,
  };
}

export function zoomBucketKey(zoom: number, dpr: number): number {
  return Math.round(clampZoom(zoom) * clampEffectiveDpr(dpr) * 100);
}

export function twipsPerCssPx(zoom: number): number {
  return TWIPS_PER_CSS_PX_AT_100 / clampZoom(zoom);
}

export function twipsToCssPx(twips: number, zoom: number): number {
  if (!Number.isFinite(twips)) {
    return 0;
  }
  const out = (twips / TWIPS_PER_CSS_PX_AT_100) * clampZoom(zoom);
  if (!Number.isFinite(out)) {
    return twips < 0 ? -MAX_SAFE_COORDINATE_TWIPS : MAX_SAFE_COORDINATE_TWIPS;
  }
  return out;
}

export function cssPxToTwips(cssPx: number, zoom: number): number {
  if (!Number.isFinite(cssPx)) {
    return 0;
  }
  const out = Math.round((cssPx * TWIPS_PER_CSS_PX_AT_100) / clampZoom(zoom));
  if (!Number.isFinite(out)) {
    return cssPx < 0 ? -MAX_SAFE_COORDINATE_TWIPS : MAX_SAFE_COORDINATE_TWIPS;
  }
  return out;
}

export function computeFitWidthZoom(
  docWidthTwips: number,
  viewportWidthCss: number,
  paddingCss = 32,
): number {
  if (
    !Number.isFinite(docWidthTwips) ||
    docWidthTwips <= 0 ||
    !Number.isFinite(viewportWidthCss)
  ) {
    return 1.0;
  }
  const safePadding = Number.isFinite(paddingCss) ? paddingCss : 32;
  const rawUsable = viewportWidthCss - safePadding;
  if (!Number.isFinite(rawUsable)) {
    return 1.0;
  }
  const usableWidth = Math.max(120, rawUsable);
  const docWidthAt100 = docWidthTwips / TWIPS_PER_CSS_PX_AT_100;
  if (!Number.isFinite(docWidthAt100) || docWidthAt100 <= 0) {
    return 1.0;
  }
  return clampZoom(usableWidth / docWidthAt100);
}

export function twipRectToViewportDeviceRect(
  rect: TwipRect,
  scrollXCss: number,
  scrollYCss: number,
  zoom: number,
  dpr: number,
): DeviceRect {
  const safeDpr = clampEffectiveDpr(dpr);
  const safeScrollX = Number.isFinite(scrollXCss) ? scrollXCss : 0;
  const safeScrollY = Number.isFinite(scrollYCss) ? scrollYCss : 0;
  const xCss = twipsToCssPx(rect.x, zoom) - safeScrollX;
  const yCss = twipsToCssPx(rect.y, zoom) - safeScrollY;
  const wCss = twipsToCssPx(rect.width, zoom);
  const hCss = twipsToCssPx(rect.height, zoom);
  const xDev = Number.isFinite(xCss) ? Math.round(xCss * safeDpr) : 0;
  const yDev = Number.isFinite(yCss) ? Math.round(yCss * safeDpr) : 0;
  const wDev = Number.isFinite(wCss) ? Math.round(wCss * safeDpr) : 1;
  const hDev = Number.isFinite(hCss) ? Math.round(hCss * safeDpr) : 1;
  return {
    x: Number.isFinite(xDev) ? xDev : 0,
    y: Number.isFinite(yDev) ? yDev : 0,
    width: Number.isFinite(wDev) ? Math.max(1, wDev) : 1,
    height: Number.isFinite(hDev) ? Math.max(1, hDev) : 1,
  };
}

export function rectsIntersectTwips(a: TwipRect, b: TwipRect): boolean {
  if (
    !Number.isFinite(a.x) ||
    !Number.isFinite(a.y) ||
    !Number.isFinite(a.width) ||
    !Number.isFinite(a.height) ||
    !Number.isFinite(b.x) ||
    !Number.isFinite(b.y) ||
    !Number.isFinite(b.width) ||
    !Number.isFinite(b.height)
  ) {
    return false;
  }
  if (a.width <= 0 || a.height <= 0 || b.width <= 0 || b.height <= 0) {
    return false;
  }
  const aRight = a.x + a.width;
  const aBottom = a.y + a.height;
  const bRight = b.x + b.width;
  const bBottom = b.y + b.height;
  return a.x < bRight && aRight > b.x && a.y < bBottom && aBottom > b.y;
}

export function computeVisibleTileGrid(
  params: VisibleTileGridParams,
): TileDescriptor[] {
  if (
    !Number.isFinite(params.docWidthTwips) ||
    !Number.isFinite(params.docHeightTwips) ||
    !Number.isFinite(params.viewportWidthCss) ||
    !Number.isFinite(params.viewportHeightCss) ||
    params.docWidthTwips <= 0 ||
    params.docHeightTwips <= 0 ||
    params.viewportWidthCss <= 0 ||
    params.viewportHeightCss <= 0
  ) {
    return [];
  }

  const zoom = clampZoom(params.zoom);
  const dpr = clampEffectiveDpr(params.dpr);
  const safePart =
    Number.isInteger(params.part) && params.part >= 0 ? params.part : 0;
  const safeDocWidthTwips = Math.min(
    MAX_SAFE_COORDINATE_TWIPS,
    params.docWidthTwips,
  );
  const safeDocHeightTwips = Math.min(
    MAX_SAFE_COORDINATE_TWIPS,
    params.docHeightTwips,
  );
  const safeScrollX = Number.isFinite(params.scrollXCss)
    ? Math.max(0, params.scrollXCss)
    : 0;
  const safeScrollY = Number.isFinite(params.scrollYCss)
    ? Math.max(0, params.scrollYCss)
    : 0;
  const safeViewportWidthCss = Math.min(
    MAX_VIEWPORT_DIMENSION_CSS_PX,
    params.viewportWidthCss,
  );
  const safeViewportHeightCss = Math.min(
    MAX_VIEWPORT_DIMENSION_CSS_PX,
    params.viewportHeightCss,
  );
  const rawTileSize =
    params.tileSizeCssPx !== undefined && Number.isFinite(params.tileSizeCssPx)
      ? params.tileSizeCssPx
      : DEFAULT_TILE_SIZE_CSS_PX;
  const tileSizeCss = Math.max(64, Math.min(512, Math.floor(rawTileSize)));
  const rawOverscan =
    params.overscanTiles !== undefined && Number.isFinite(params.overscanTiles)
      ? params.overscanTiles
      : 0;
  const overscan = Math.max(0, Math.min(2, Math.floor(rawOverscan)));

  const docWidthCss = Math.max(1, twipsToCssPx(safeDocWidthTwips, zoom));
  const docHeightCss = Math.max(1, twipsToCssPx(safeDocHeightTwips, zoom));
  const maxCol = Math.max(0, Math.ceil(docWidthCss / tileSizeCss) - 1);
  const maxRow = Math.max(0, Math.ceil(docHeightCss / tileSizeCss) - 1);

  if (safeScrollX >= docWidthCss || safeScrollY >= docHeightCss) {
    return [];
  }

  const startCol = Math.max(
    0,
    Math.floor(safeScrollX / tileSizeCss) - overscan,
  );
  const endCol = Math.min(
    maxCol,
    Math.floor(
      Math.max(0, safeScrollX + safeViewportWidthCss - 1) / tileSizeCss,
    ) + overscan,
  );
  const startRow = Math.max(
    0,
    Math.floor(safeScrollY / tileSizeCss) - overscan,
  );
  const endRow = Math.min(
    maxRow,
    Math.floor(
      Math.max(0, safeScrollY + safeViewportHeightCss - 1) / tileSizeCss,
    ) + overscan,
  );

  if (
    !Number.isSafeInteger(startCol) ||
    !Number.isSafeInteger(endCol) ||
    !Number.isSafeInteger(startRow) ||
    !Number.isSafeInteger(endRow) ||
    startCol > endCol ||
    startRow > endRow
  ) {
    return [];
  }

  const bucket = zoomBucketKey(zoom, dpr);
  const tileTwipsSpan = Math.max(1, cssPxToTwips(tileSizeCss, zoom));
  const tiles: TileDescriptor[] = [];

  for (let row = startRow; row <= endRow; row += 1) {
    if (tiles.length >= MAX_VISIBLE_TILES_PER_FRAME) {
      return tiles;
    }
    const cssY = row * tileSizeCss;
    const tilePosYTwips = Math.max(0, row * tileTwipsSpan);
    if (tilePosYTwips >= safeDocHeightTwips) {
      continue;
    }
    const remainingHeightTwips = safeDocHeightTwips - tilePosYTwips;
    const tileHeightTwips = Math.max(
      1,
      Math.min(tileTwipsSpan, remainingHeightTwips),
    );
    const tileHeightCss = Math.max(1, twipsToCssPx(tileHeightTwips, zoom));
    const canvasHeightPx = Math.max(
      1,
      Math.min(MAX_LOK_TILE_DIMENSION_PX, Math.round(tileHeightCss * dpr)),
    );

    for (let col = startCol; col <= endCol; col += 1) {
      if (tiles.length >= MAX_VISIBLE_TILES_PER_FRAME) {
        return tiles;
      }
      const cssX = col * tileSizeCss;
      const tilePosXTwips = Math.max(0, col * tileTwipsSpan);
      if (tilePosXTwips >= safeDocWidthTwips) {
        continue;
      }
      const remainingWidthTwips = safeDocWidthTwips - tilePosXTwips;
      const tileWidthTwips = Math.max(
        1,
        Math.min(tileTwipsSpan, remainingWidthTwips),
      );
      const tileWidthCss = Math.max(1, twipsToCssPx(tileWidthTwips, zoom));
      const canvasWidthPx = Math.max(
        1,
        Math.min(MAX_LOK_TILE_DIMENSION_PX, Math.round(tileWidthCss * dpr)),
      );

      const rawDestX = Math.round((cssX - safeScrollX) * dpr);
      const rawDestY = Math.round((cssY - safeScrollY) * dpr);
      const destDeviceX = Number.isFinite(rawDestX) ? rawDestX : 0;
      const destDeviceY = Number.isFinite(rawDestY) ? rawDestY : 0;
      const key = `${safePart}:${bucket}:${col}:${row}:${canvasWidthPx}x${canvasHeightPx}`;

      tiles.push({
        key,
        part: safePart,
        col,
        row,
        zoomBucket: bucket,
        tilePosXTwips,
        tilePosYTwips,
        tileWidthTwips,
        tileHeightTwips,
        canvasWidthPx,
        canvasHeightPx,
        destDeviceX,
        destDeviceY,
        rectTwips: {
          x: tilePosXTwips,
          y: tilePosYTwips,
          width: tileWidthTwips,
          height: tileHeightTwips,
        },
      });
    }
  }

  return tiles;
}

export function mapDomModifiersToLok(event: MouseModifiersLike): number {
  let mod = 0;
  if (event.shiftKey) {
    mod |= LOK_KEY_SHIFT;
  }
  if (event.ctrlKey || event.metaKey) {
    mod |= LOK_KEY_MOD1;
  }
  if (event.altKey) {
    mod |= LOK_KEY_MOD2;
  }
  return mod;
}

export function mapDomMouseButtonsToLok(
  button: number,
  buttons?: number,
): number {
  if (typeof buttons === "number" && buttons > 0) {
    let mask = 0;
    if ((buttons & 1) !== 0) mask |= 1; // left
    if ((buttons & 4) !== 0) mask |= 2; // middle
    if ((buttons & 2) !== 0) mask |= 4; // right
    if (mask > 0) {
      return mask;
    }
  }
  if (button === 0) return 1;
  if (button === 1) return 2;
  if (button === 2) return 4;
  return 1;
}

const SPECIAL_KEY_MAP: Record<string, number> = {
  Enter: LOK_KEY_RETURN,
  Escape: LOK_KEY_ESCAPE,
  Tab: LOK_KEY_TAB,
  Backspace: LOK_KEY_BACKSPACE,
  Insert: LOK_KEY_INSERT,
  Delete: LOK_KEY_DELETE,
  ArrowUp: LOK_KEY_UP,
  ArrowDown: LOK_KEY_DOWN,
  ArrowLeft: LOK_KEY_LEFT,
  ArrowRight: LOK_KEY_RIGHT,
  Home: LOK_KEY_HOME,
  End: LOK_KEY_END,
  PageUp: LOK_KEY_PAGEUP,
  PageDown: LOK_KEY_PAGEDOWN,
  F1: 768,
  F2: 769,
  F3: 770,
  F4: 771,
  F5: 772,
  F6: 773,
  F7: 774,
  F8: 775,
  F9: 776,
  F10: 777,
  F11: 778,
  F12: 779,
};

const MODIFIER_ONLY_KEYS = new Set([
  "Shift",
  "Control",
  "Meta",
  "Alt",
  "AltGraph",
  "CapsLock",
  "NumLock",
  "ScrollLock",
  "Dead",
  "Process",
]);

/**
 * Translates a DOM keyboard event into LibreOffice VCL `{ charCode, keyCode }`,
 * or `null` for standalone modifier keys.
 */
export function mapDomKeyboardEventToLokKey(
  event: KeyboardEventLike,
): { charCode: number; keyCode: number } | null {
  if (!event.key || MODIFIER_ONLY_KEYS.has(event.key)) {
    return null;
  }

  const mod = mapDomModifiersToLok(event);
  const special = SPECIAL_KEY_MAP[event.key];
  if (special !== undefined) {
    return { charCode: 0, keyCode: special | mod };
  }

  if (event.key === " ") {
    return {
      charCode: event.ctrlKey || event.metaKey || event.altKey ? 0 : 0x20,
      keyCode: LOK_KEY_SPACE | mod,
    };
  }

  const codepoints = Array.from(event.key);
  if (codepoints.length === 1) {
    const cp = codepoints[0]?.codePointAt(0) ?? 0;
    if (cp >= 0x20) {
      if (event.ctrlKey || event.metaKey || event.altKey) {
        const upper = event.key.toUpperCase().charCodeAt(0);
        const vclBase =
          upper >= 65 && upper <= 90
            ? 512 + (upper - 65)
            : upper >= 48 && upper <= 57
              ? 256 + (upper - 48)
              : 0;
        return { charCode: 0, keyCode: vclBase | mod };
      }
      return { charCode: cp, keyCode: 0 };
    }
  }

  return null;
}

/**
 * Computes approximate 1-based page index and total page count for Writer documents
 * using standard US Letter height (15840 twips = 11 inches) when scrolling vertically.
 */
export function computeWriterPageIndicator(
  scrollYCss: number,
  docHeightTwips: number,
  zoom: number,
): { currentPage: number; totalPages: number } {
  const PAGE_HEIGHT_TWIPS = 15840;
  const safeDocHeight = Number.isFinite(docHeightTwips)
    ? Math.max(1, docHeightTwips)
    : 1;
  const safeScrollY = Number.isFinite(scrollYCss)
    ? Math.max(0, scrollYCss)
    : 0;
  const totalPages = Math.max(1, Math.ceil(safeDocHeight / PAGE_HEIGHT_TWIPS));
  const scrollTwips = Math.max(0, cssPxToTwips(safeScrollY, zoom));
  const currentPage = Math.min(
    totalPages,
    Math.max(1, Math.floor(scrollTwips / PAGE_HEIGHT_TWIPS) + 1),
  );
  return { currentPage, totalPages };
}
