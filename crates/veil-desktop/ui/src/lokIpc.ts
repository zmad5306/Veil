/**
 * Typed zero-knowledge IPC & event client for Veil's sandboxed LibreOfficeKit
 * WYSIWYG Office bridge (`crates/veil-desktop/src/lok_bridge.rs`, Story #97).
 *
 * Security Invariants:
 * - Zero ambient network calls, zero `blob:`, zero `data:`, zero Base64 tile decoding.
 * - Binary RGBA tiles & previews decode strictly from `[width_u32_le][height_u32_le][rgba]`
 *   frames; any transient `number[]` array (macOS WKWebView `postMessage`) is immediately
 *   zeroed in place via `.fill(0)`.
 * - Client-side UNO command pre-check enforces defense-in-depth alongside host + worker
 *   fail-closed UNO guards.
 * - Zero `.css` imports so Node `--experimental-strip-types` unit tests import this module directly.
 */

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { OpenDocumentSessionDto } from "./ipc.ts";
import type {
  EditorIoCloseRequest,
  EditorIoCloseResponseDto,
  EditorSaveDocumentRequest,
  EditorSaveDocumentResponseDto,
} from "./editorSaveControls.ts";
import type { WatermarkSpecDto } from "./watermarkIpc.ts";

export const MAX_LOK_TILE_DIMENSION_PX = 2048;
export const MAX_LOK_PREVIEW_DIMENSION_PX = 1024;
export const MAX_LOK_TILE_RGBA_BYTES = 16 * 1024 * 1024;
export const LOK_TILE_BINARY_HEADER_BYTES = 8;

export const EVENT_LOK_INVALIDATE_TILES = "veil://lok-invalidate-tiles";
export const EVENT_LOK_CURSOR = "veil://lok-cursor";
export const EVENT_LOK_SELECTION = "veil://lok-selection";
export const EVENT_LOK_STATE_CHANGED = "veil://lok-state-changed";
export const EVENT_LOK_CELL_FORMULA = "veil://lok-cell-formula";
export const EVENT_LOK_CELL_ADDRESS = "veil://lok-cell-address";
export const EVENT_LOK_DOCUMENT_SIZE_CHANGED = "veil://lok-document-size-changed";
export const EVENT_LOK_PARTS_CHANGED = "veil://lok-parts-changed";

export type LokDocumentFormat = "docx" | "xlsx" | "pptx";
export type LokDocumentType =
  | "text"
  | "spreadsheet"
  | "presentation"
  | "drawing"
  | "other";
export type LokKeyEventType = "key_input" | "key_up";
export type LokMouseEventType =
  | "mouse_button_down"
  | "mouse_button_up"
  | "mouse_move";
export type LokTextSelectionType = "start" | "end" | "reset";

export interface TwipRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface PartInfo {
  index: number;
  name: string;
  hash?: string | null;
}

export interface LokDocumentMetadataDto {
  doc_type: LokDocumentType;
  width_twips: number;
  height_twips: number;
  parts: PartInfo[];
  active_part: number;
}

export interface LokRuntimeStatusDto {
  available: boolean;
  discovery_source: string;
  display_path?: string;
  worker_binary_available: boolean;
  sandbox_tier: string;
  sandbox_compliant: boolean;
  supported_formats: string[];
  fallback_available: boolean;
  detail: string;
}

export interface LokOpenDocumentRequest {
  document_session_id?: string;
  workspace_id?: string;
  resource_id?: string;
  device_id?: string;
  passphrase?: string;
  expected_session_id?: string;
  close_previous_sessions?: boolean;
  read_only?: boolean;
  skip_edit_lease?: boolean;
}

export interface LokInitialEventDto {
  event: string;
  payload: Record<string, unknown>;
}

export interface LokOpenDocumentResponseDto {
  document: OpenDocumentSessionDto;
  metadata: LokDocumentMetadataDto;
  format: LokDocumentFormat;
  channel_id: string;
  watermark_spec: WatermarkSpecDto;
  sandbox_tier: string;
  purged_previous_sessions: number;
  initial_events?: LokInitialEventDto[];
}

export interface LokRenderTileRequest {
  document_session_id: string;
  expected_session_id?: string;
  part: number;
  canvas_width_px: number;
  canvas_height_px: number;
  tile_pos_x_twips: number;
  tile_pos_y_twips: number;
  tile_width_twips: number;
  tile_height_twips: number;
}

export interface LokRenderPartPreviewRequest {
  document_session_id: string;
  expected_session_id?: string;
  part: number;
  max_width_px: number;
  max_height_px: number;
}

export interface LokRenderedTileDto {
  width: number;
  height: number;
  rgba: Uint8ClampedArray;
}

export interface LokPostKeyRequest {
  document_session_id: string;
  expected_session_id?: string;
  event_type: LokKeyEventType;
  char_code: number;
  key_code: number;
}

export interface LokPostMouseRequest {
  document_session_id: string;
  expected_session_id?: string;
  event_type: LokMouseEventType;
  x_twips: number;
  y_twips: number;
  count: number;
  buttons: number;
  modifier: number;
}

export interface LokPostUnoCommandRequest {
  document_session_id: string;
  expected_session_id?: string;
  command: string;
  arguments_json?: string;
}

export interface LokSetPartRequest {
  document_session_id: string;
  expected_session_id?: string;
  part: number;
}

export interface LokSetCellFormulaRequest {
  document_session_id: string;
  expected_session_id?: string;
  cell_address?: string;
  formula: string;
}

export interface LokSetClientZoomRequest {
  document_session_id: string;
  expected_session_id?: string;
  tile_pixel_width: number;
  tile_pixel_height: number;
  tile_twip_width: number;
  tile_twip_height: number;
}

export interface LokSelectTextRequest {
  document_session_id: string;
  expected_session_id?: string;
  selection_type: LokTextSelectionType;
  x_twips: number;
  y_twips: number;
}

export interface LokDocumentSessionRefRequest {
  document_session_id: string;
  expected_session_id?: string;
}

export interface LokCommandAckDto {
  ok: boolean;
  events_emitted: number;
}

export interface LokInvalidateTilesEvent {
  document_session_id: string;
  part?: number | null;
  rect_twips?: TwipRect | null;
}

export interface LokCursorEvent {
  document_session_id: string;
  rect_twips?: TwipRect | null;
}

export interface LokSelectionEvent {
  document_session_id: string;
  rects_twips: TwipRect[];
}

export interface LokStateChangedEvent {
  document_session_id: string;
  command: string;
  value: string;
}

export interface LokCellFormulaEvent {
  document_session_id: string;
  formula: string;
  cell_address?: string;
}

export interface LokCellAddressEvent {
  document_session_id: string;
  cell_address: string;
}

export interface LokDocumentSizeChangedEvent {
  document_session_id: string;
  width_twips: number;
  height_twips: number;
}

export interface LokPartsChangedEvent {
  document_session_id: string;
  parts: PartInfo[];
  active_part: number;
  width_twips?: number;
  height_twips?: number;
}

export type LokUnlistenFn = () => void;

export interface LokIpcDeps {
  lokRuntimeStatus: () => Promise<LokRuntimeStatusDto>;
  lokOpenDocument: (
    request: LokOpenDocumentRequest,
  ) => Promise<LokOpenDocumentResponseDto>;
  lokRenderTile: (request: LokRenderTileRequest) => Promise<LokRenderedTileDto>;
  lokRenderPartPreview: (
    request: LokRenderPartPreviewRequest,
  ) => Promise<LokRenderedTileDto>;
  lokPostKey: (request: LokPostKeyRequest) => Promise<LokCommandAckDto>;
  lokPostMouse: (request: LokPostMouseRequest) => Promise<LokCommandAckDto>;
  lokPostUnoCommand: (
    request: LokPostUnoCommandRequest,
  ) => Promise<LokCommandAckDto>;
  lokSetPart: (request: LokSetPartRequest) => Promise<LokDocumentMetadataDto>;
  lokSetCellFormula: (
    request: LokSetCellFormulaRequest,
  ) => Promise<LokCommandAckDto>;
  lokSetClientZoom: (
    request: LokSetClientZoomRequest,
  ) => Promise<LokCommandAckDto>;
  lokSelectText: (request: LokSelectTextRequest) => Promise<LokCommandAckDto>;
  lokResetSelection: (
    request: LokDocumentSessionRefRequest,
  ) => Promise<LokCommandAckDto>;
  lokPollEvents: (
    request: LokDocumentSessionRefRequest,
  ) => Promise<LokCommandAckDto>;
  lokSaveDocument: (
    request: EditorSaveDocumentRequest,
  ) => Promise<EditorSaveDocumentResponseDto>;
  lokCloseDocument: (
    request: EditorIoCloseRequest,
  ) => Promise<EditorIoCloseResponseDto>;
  listenInvalidateTiles: (
    handler: (evt: LokInvalidateTilesEvent) => void,
  ) => Promise<LokUnlistenFn>;
  listenCursor: (
    handler: (evt: LokCursorEvent) => void,
  ) => Promise<LokUnlistenFn>;
  listenSelection: (
    handler: (evt: LokSelectionEvent) => void,
  ) => Promise<LokUnlistenFn>;
  listenStateChanged: (
    handler: (evt: LokStateChangedEvent) => void,
  ) => Promise<LokUnlistenFn>;
  listenCellFormula: (
    handler: (evt: LokCellFormulaEvent) => void,
  ) => Promise<LokUnlistenFn>;
  listenCellAddress: (
    handler: (evt: LokCellAddressEvent) => void,
  ) => Promise<LokUnlistenFn>;
  listenDocumentSizeChanged: (
    handler: (evt: LokDocumentSizeChangedEvent) => void,
  ) => Promise<LokUnlistenFn>;
  listenPartsChanged: (
    handler: (evt: LokPartsChangedEvent) => void,
  ) => Promise<LokUnlistenFn>;
}

/**
 * Returns the LOK Office format (`"docx" | "xlsx" | "pptx"`) for a filename, or `null`
 * for non-Office documents (`.txt`, `.md`, `.pdf`, images) or unsafe filenames.
 */
export function detectLokDocumentFormat(
  filename: string,
): LokDocumentFormat | null {
  if (!filename || typeof filename !== "string") {
    return null;
  }
  for (let i = 0; i < filename.length; i += 1) {
    const code = filename.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return null;
    }
  }
  const base = filename.split(/[\\/]/).pop()?.trim() ?? "";
  if (!base || base.startsWith(".")) {
    return null;
  }
  const dot = base.lastIndexOf(".");
  if (dot <= 0 || dot === base.length - 1) {
    return null;
  }
  const ext = base.slice(dot + 1).toLowerCase();
  if (ext === "docx" || ext === "xlsx" || ext === "pptx") {
    return ext;
  }
  return null;
}

/**
 * Returns `true` strictly for `.docx`, `.xlsx`, and `.pptx` filenames eligible for
 * Veil's sandboxed LibreOfficeKit WYSIWYG canvas editor.
 */
export function isOfficeLokFilename(filename: string): boolean {
  return detectLokDocumentFormat(filename) !== null;
}

const CLIENT_DANGEROUS_UNO_DENYLIST = new Set<string>([
  ".uno:open",
  ".uno:openurl",
  ".uno:openfromwriter",
  ".uno:openfromcalc",
  ".uno:openfromimpress",
  ".uno:openremote",
  ".uno:save",
  ".uno:saveas",
  ".uno:saveacopy",
  ".uno:saveall",
  ".uno:saveasremote",
  ".uno:saveastemplate",
  ".uno:exportto",
  ".uno:exporttopdf",
  ".uno:exportdirecttopdf",
  ".uno:exporttoepub",
  ".uno:exportdirecttoepub",
  ".uno:print",
  ".uno:printdefault",
  ".uno:printpreview",
  ".uno:printersetup",
  ".uno:runmacro",
  ".uno:basicideappear",
  ".uno:macroorganizer",
  ".uno:scriptorganizer",
  ".uno:openhyperlinkoncursor",
  ".uno:followhyperlink",
  ".uno:insertgraphic",
  ".uno:insertdoc",
  ".uno:insertfile",
  ".uno:insertobject",
  ".uno:insertobjectfloatingframe",
  ".uno:insertobjectole",
  ".uno:insertplugin",
  ".uno:insertsound",
  ".uno:insertvideo",
  ".uno:sendmail",
  ".uno:sendmailasdoc",
  ".uno:sendmailaspdf",
  ".uno:quit",
  ".uno:closedoc",
  ".uno:closewin",
]);

const CLIENT_ALLOWED_UNO_COMMANDS = new Set<string>([
  ".uno:Undo",
  ".uno:Redo",
  ".uno:Cut",
  ".uno:Copy",
  ".uno:Paste",
  ".uno:PasteUnformatted",
  ".uno:SelectAll",
  ".uno:Bold",
  ".uno:Italic",
  ".uno:Underline",
  ".uno:Strikeout",
  ".uno:CharFontName",
  ".uno:FontHeight",
  ".uno:Grow",
  ".uno:Shrink",
  ".uno:Color",
  ".uno:FontColor",
  ".uno:BackColor",
  ".uno:CharBackColor",
  ".uno:BackgroundColor",
  ".uno:ResetAttributes",
  ".uno:LeftPara",
  ".uno:CenterPara",
  ".uno:RightPara",
  ".uno:JustifyPara",
  ".uno:AlignLeft",
  ".uno:AlignHorizontalCenter",
  ".uno:AlignRight",
  ".uno:AlignBlock",
  ".uno:DefaultBullet",
  ".uno:DefaultNumbering",
  ".uno:IncrementIndent",
  ".uno:DecrementIndent",
  ".uno:StyleApply",
  ".uno:ParaStyle",
  ".uno:InsertTable",
  ".uno:InsertRowsBefore",
  ".uno:InsertRowsAfter",
  ".uno:InsertColumnsBefore",
  ".uno:InsertColumnsAfter",
  ".uno:DeleteRows",
  ".uno:DeleteColumns",
  ".uno:DeleteTable",
  ".uno:InsertPagebreak",
  ".uno:InsertTextFrame",
  ".uno:GoToCell",
  ".uno:EnterString",
  ".uno:NumberFormatValue",
  ".uno:NumberFormatStandard",
  ".uno:NumberFormatCurrency",
  ".uno:NumberFormatPercent",
  ".uno:NumberFormatDecimal",
  ".uno:NumberFormatDate",
  ".uno:NumberFormatIncDecimals",
  ".uno:NumberFormatDecDecimals",
  ".uno:WrapText",
  ".uno:ToggleMergeCells",
  ".uno:Insert",
  ".uno:Remove",
  ".uno:Name",
  ".uno:JumpToTable",
  ".uno:Calculate",
  ".uno:CalculateHard",
  ".uno:SortAscending",
  ".uno:SortDescending",
  ".uno:ClearContents",
  ".uno:InsertPage",
  ".uno:DuplicatePage",
  ".uno:DeletePage",
  ".uno:MovePageUp",
  ".uno:MovePageDown",
  ".uno:InsertText",
  ".uno:Text",
  ".uno:DrawText",
  ".uno:AssignLayout",
]);

/**
 * Defense-in-depth client-side UNO guard mirroring `veil-lok-worker/src/uno_guard.rs`.
 * Returns `true` when the command MUST be blocked fail-closed (both host and worker
 * independently enforce the same policy).
 */
export function isBlockedUnoCommandClient(command: string): boolean {
  if (!command || typeof command !== "string") {
    return true;
  }
  const trimmed = command.trim();
  if (!trimmed.startsWith(".uno:")) {
    return true;
  }
  if (CLIENT_DANGEROUS_UNO_DENYLIST.has(trimmed.toLowerCase())) {
    return true;
  }
  return !CLIENT_ALLOWED_UNO_COMMANDS.has(trimmed);
}

function scrubRawBinarySource(raw: unknown, scrubTypedSource: boolean): void {
  try {
    if (Array.isArray(raw)) {
      (raw as unknown[]).fill(0);
    } else if (scrubTypedSource) {
      if (raw instanceof Uint8Array || raw instanceof Uint8ClampedArray) {
        raw.fill(0);
      } else if (raw instanceof ArrayBuffer) {
        if (raw.byteLength > 0) {
          new Uint8Array(raw).fill(0);
        }
      } else if (ArrayBuffer.isView(raw)) {
        if (raw.byteLength > 0) {
          new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength).fill(0);
        }
      }
    }
  } catch {
    // Ignore detached ArrayBuffers or frozen/read-only views during best-effort scrub.
  }
}

/**
 * Normalizes a raw binary IPC tile payload (`[width_u32_le: 4B][height_u32_le: 4B][RGBA8]`)
 * into a validated `{ width, height, rgba: Uint8ClampedArray }`.
 *
 * Security Invariants:
 * - Rejects Base64 strings, plain objects, truncated headers, dimension overflows, and
 *   byte-length mismatches fail-closed.
 * - Immediately scrubs transient `ArrayBuffer`/`Uint8Array` (when `scrubSource = true`, the
 *   default) AND `number[]` payloads (macOS WKWebView fallback) via `.fill(0)` on both
 *   success and error paths so zero unowned pixel copies linger on the JS heap.
 * - Zeroes any partially allocated `Uint8ClampedArray` on validation failure.
 */
export function normalizeLokBinaryTilePayload(
  raw: unknown,
  maxDimensionPx: number = MAX_LOK_TILE_DIMENSION_PX,
  scrubSource = true,
): LokRenderedTileDto {
  let bytes: Uint8Array;
  let transientSourceArray: number[] | null = null;

  try {
    if (raw instanceof Uint8Array) {
      bytes = raw;
    } else if (raw instanceof ArrayBuffer) {
      bytes = new Uint8Array(raw);
    } else if (ArrayBuffer.isView(raw)) {
      bytes = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
    } else if (Array.isArray(raw)) {
      transientSourceArray = raw as number[];
      const copied = new Uint8Array(raw.length);
      for (let i = 0; i < raw.length; i += 1) {
        const v = raw[i];
        if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > 255) {
          copied.fill(0);
          transientSourceArray.fill(0);
          throw new Error(
            "Malformed binary LOK tile payload: non-byte entry rejected fail-closed.",
          );
        }
        copied[i] = v;
      }
      transientSourceArray.fill(0);
      bytes = copied;
    } else {
      throw new Error(
        "Unsupported LOK tile IPC response type (expected raw binary bytes, not string/JSON).",
      );
    }
  } catch (err) {
    scrubRawBinarySource(raw, scrubSource);
    if (err instanceof TypeError) {
      throw new Error(
        "Detached or unreadable LOK binary tile payload rejected fail-closed.",
      );
    }
    throw err;
  }

  try {
    if (
      !Number.isInteger(maxDimensionPx) ||
      maxDimensionPx < 1 ||
      maxDimensionPx > MAX_LOK_TILE_DIMENSION_PX
    ) {
      throw new Error(
        `Invalid LOK maxDimensionPx (${maxDimensionPx}); must be integer in 1..=${MAX_LOK_TILE_DIMENSION_PX}.`,
      );
    }
    if (bytes.byteLength < LOK_TILE_BINARY_HEADER_BYTES) {
      throw new Error(
        `Truncated LOK tile payload (${bytes.byteLength} bytes < ${LOK_TILE_BINARY_HEADER_BYTES}-byte header).`,
      );
    }
    const view = new DataView(
      bytes.buffer,
      bytes.byteOffset,
      LOK_TILE_BINARY_HEADER_BYTES,
    );
    const width = view.getUint32(0, true);
    const height = view.getUint32(4, true);

    if (
      !Number.isInteger(width) ||
      !Number.isInteger(height) ||
      width < 1 ||
      height < 1 ||
      width > maxDimensionPx ||
      height > maxDimensionPx
    ) {
      throw new Error(
        `LOK tile dimensions (${width}x${height}) violate bounds (1..=${maxDimensionPx}).`,
      );
    }

    const expectedRgbaBytes = width * height * 4;
    if (expectedRgbaBytes > MAX_LOK_TILE_RGBA_BYTES) {
      throw new Error(
        `LOK tile RGBA byte size (${expectedRgbaBytes}) exceeds maximum (${MAX_LOK_TILE_RGBA_BYTES}).`,
      );
    }

    const actualRgbaBytes = bytes.byteLength - LOK_TILE_BINARY_HEADER_BYTES;
    if (actualRgbaBytes !== expectedRgbaBytes) {
      throw new Error(
        `LOK tile RGBA byte length mismatch: expected ${expectedRgbaBytes}, got ${actualRgbaBytes}.`,
      );
    }

    const rgba = new Uint8ClampedArray(expectedRgbaBytes);
    rgba.set(bytes.subarray(LOK_TILE_BINARY_HEADER_BYTES));
    return { width, height, rgba };
  } finally {
    // Scrub transient staging copy immediately so no unowned pixel copy lingers in JS RAM.
    if (scrubSource || transientSourceArray !== null) {
      scrubRawBinarySource(bytes, true);
    }
  }
}

/**
 * Validates and normalizes raw RGBA pixel bytes when width/height are supplied separately.
 * Always scrubs transient `number[]` payloads (and typed binary sources when `scrubSource = true`)
 * in a `finally` block even when dimension validation throws early.
 */
export function normalizeLokRgbaBytes(
  raw: unknown,
  width: number,
  height: number,
  maxDimensionPx: number = MAX_LOK_TILE_DIMENSION_PX,
  scrubSource = true,
): Uint8ClampedArray {
  try {
    if (
      !Number.isInteger(maxDimensionPx) ||
      maxDimensionPx < 1 ||
      maxDimensionPx > MAX_LOK_TILE_DIMENSION_PX
    ) {
      throw new Error(
        `Invalid LOK maxDimensionPx (${maxDimensionPx}); must be integer in 1..=${MAX_LOK_TILE_DIMENSION_PX}.`,
      );
    }
    if (
      !Number.isInteger(width) ||
      !Number.isInteger(height) ||
      width < 1 ||
      height < 1 ||
      width > maxDimensionPx ||
      height > maxDimensionPx
    ) {
      throw new Error(
        `LOK RGBA dimensions (${width}x${height}) violate bounds (1..=${maxDimensionPx}).`,
      );
    }
    const expected = width * height * 4;
    if (expected > MAX_LOK_TILE_RGBA_BYTES) {
      throw new Error(
        `LOK RGBA byte size (${expected}) exceeds maximum (${MAX_LOK_TILE_RGBA_BYTES}).`,
      );
    }

    let out: Uint8ClampedArray;
    if (raw instanceof Uint8ClampedArray || raw instanceof Uint8Array) {
      out = new Uint8ClampedArray(raw.length);
      try {
        out.set(raw);
      } catch {
        out.fill(0);
        throw new Error(
          "Detached or unreadable LOK RGBA view rejected fail-closed.",
        );
      }
    } else if (raw instanceof ArrayBuffer) {
      let tmp: Uint8ClampedArray | null = null;
      try {
        const view = new Uint8Array(raw);
        tmp = new Uint8ClampedArray(view.length);
        tmp.set(view);
      } catch {
        tmp?.fill(0);
        throw new Error(
          "Detached or unreadable LOK RGBA ArrayBuffer rejected fail-closed.",
        );
      }
      out = tmp;
    } else if (Array.isArray(raw)) {
      const arr = raw as number[];
      out = new Uint8ClampedArray(arr.length);
      for (let i = 0; i < arr.length; i += 1) {
        const v = arr[i];
        if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > 255) {
          out.fill(0);
          throw new Error(
            "Malformed LOK RGBA number[] payload rejected fail-closed.",
          );
        }
        out[i] = v;
      }
    } else {
      throw new Error("Unsupported LOK RGBA payload type rejected fail-closed.");
    }

    if (out.byteLength !== expected) {
      out.fill(0);
      throw new Error(
        `LOK RGBA byte length mismatch: expected ${expected}, got ${out.byteLength}.`,
      );
    }
    return out;
  } finally {
    scrubRawBinarySource(raw, scrubSource);
  }
}

export async function lokRuntimeStatus(): Promise<LokRuntimeStatusDto> {
  return invoke<LokRuntimeStatusDto>("lok_runtime_status");
}

export async function lokOpenDocument(
  request: LokOpenDocumentRequest,
): Promise<LokOpenDocumentResponseDto> {
  return invoke<LokOpenDocumentResponseDto>("lok_open_document", { request });
}

export async function lokRenderTile(
  request: LokRenderTileRequest,
): Promise<LokRenderedTileDto> {
  const raw = await invoke<ArrayBuffer | Uint8Array | number[]>(
    "lok_render_tile",
    { request },
  );
  try {
    return normalizeLokBinaryTilePayload(raw, MAX_LOK_TILE_DIMENSION_PX, true);
  } finally {
    scrubRawBinarySource(raw, true);
  }
}

export async function lokRenderPartPreview(
  request: LokRenderPartPreviewRequest,
): Promise<LokRenderedTileDto> {
  const raw = await invoke<ArrayBuffer | Uint8Array | number[]>(
    "lok_render_part_preview",
    { request },
  );
  try {
    return normalizeLokBinaryTilePayload(
      raw,
      MAX_LOK_PREVIEW_DIMENSION_PX,
      true,
    );
  } finally {
    scrubRawBinarySource(raw, true);
  }
}

export async function lokPostKey(
  request: LokPostKeyRequest,
): Promise<LokCommandAckDto> {
  return invoke<LokCommandAckDto>("lok_post_key", { request });
}

export async function lokPostMouse(
  request: LokPostMouseRequest,
): Promise<LokCommandAckDto> {
  return invoke<LokCommandAckDto>("lok_post_mouse", { request });
}

export async function lokPostUnoCommand(
  request: LokPostUnoCommandRequest,
): Promise<LokCommandAckDto> {
  if (isBlockedUnoCommandClient(request.command)) {
    throw new Error(
      `Blocked disallowed UNO command "${request.command}" fail-closed.`,
    );
  }
  return invoke<LokCommandAckDto>("lok_post_uno_command", { request });
}

export async function lokSetPart(
  request: LokSetPartRequest,
): Promise<LokDocumentMetadataDto> {
  return invoke<LokDocumentMetadataDto>("lok_set_part", { request });
}

export async function lokSetCellFormula(
  request: LokSetCellFormulaRequest,
): Promise<LokCommandAckDto> {
  return invoke<LokCommandAckDto>("lok_set_cell_formula", { request });
}

export async function lokSetClientZoom(
  request: LokSetClientZoomRequest,
): Promise<LokCommandAckDto> {
  return invoke<LokCommandAckDto>("lok_set_client_zoom", { request });
}

export async function lokSelectText(
  request: LokSelectTextRequest,
): Promise<LokCommandAckDto> {
  return invoke<LokCommandAckDto>("lok_select_text", { request });
}

export async function lokResetSelection(
  request: LokDocumentSessionRefRequest,
): Promise<LokCommandAckDto> {
  return invoke<LokCommandAckDto>("lok_reset_selection", { request });
}

export async function lokPollEvents(
  request: LokDocumentSessionRefRequest,
): Promise<LokCommandAckDto> {
  return invoke<LokCommandAckDto>("lok_poll_events", { request });
}

export async function lokSaveDocument(
  request: EditorSaveDocumentRequest,
): Promise<EditorSaveDocumentResponseDto> {
  return invoke<EditorSaveDocumentResponseDto>("lok_save_document", {
    request,
  });
}

export async function lokCloseDocument(
  request: EditorIoCloseRequest,
): Promise<EditorIoCloseResponseDto> {
  return invoke<EditorIoCloseResponseDto>("lok_close_document", { request });
}

function wrapEventListener<T>(
  eventName: string,
  handler: (payload: T) => void,
): Promise<LokUnlistenFn> {
  return listen<T>(eventName, (evt) => handler(evt.payload)).then(
    (unlisten: UnlistenFn) => () => {
      unlisten();
    },
  );
}

export const defaultLokIpcDeps: LokIpcDeps = {
  lokRuntimeStatus,
  lokOpenDocument,
  lokRenderTile,
  lokRenderPartPreview,
  lokPostKey,
  lokPostMouse,
  lokPostUnoCommand,
  lokSetPart,
  lokSetCellFormula,
  lokSetClientZoom,
  lokSelectText,
  lokResetSelection,
  lokPollEvents,
  lokSaveDocument,
  lokCloseDocument,
  listenInvalidateTiles: (handler) =>
    wrapEventListener(EVENT_LOK_INVALIDATE_TILES, handler),
  listenCursor: (handler) => wrapEventListener(EVENT_LOK_CURSOR, handler),
  listenSelection: (handler) => wrapEventListener(EVENT_LOK_SELECTION, handler),
  listenStateChanged: (handler) =>
    wrapEventListener(EVENT_LOK_STATE_CHANGED, handler),
  listenCellFormula: (handler) =>
    wrapEventListener(EVENT_LOK_CELL_FORMULA, handler),
  listenCellAddress: (handler) =>
    wrapEventListener(EVENT_LOK_CELL_ADDRESS, handler),
  listenDocumentSizeChanged: (handler) =>
    wrapEventListener(EVENT_LOK_DOCUMENT_SIZE_CHANGED, handler),
  listenPartsChanged: (handler) =>
    wrapEventListener(EVENT_LOK_PARTS_CHANGED, handler),
};
