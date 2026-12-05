/**
 * Typed IPC wrappers for Veil's view-only PDF.js & WebGL/Canvas document renderer (#40, #41).
 *
 * Security Invariants:
 * - Decrypted `.pdf`, `.png`, `.jpg`/`.jpeg`, and `.webp` payloads transfer strictly
 *   as raw binary `ArrayBuffer` bytes over Tauri IPC (`tauri::ipc::Response`) — NEVER
 *   Base64, NEVER JSON, NEVER written to disk/cache, NEVER exposed via `blob:` or `file:` URLs.
 * - Callers MUST register the returned `Uint8Array` with `ViewerMemoryScrubber` and
 *   overwrite it with zeros (`fill(0)`) immediately after decode or upon viewer closure.
 */

import { invoke } from "@tauri-apps/api/core";
import type { CapabilityAccessMode } from "./ipc";

export type ViewOnlyFormat = "pdf" | "png" | "jpeg" | "webp";

export interface ViewOnlyDocumentRequest {
  document_session_id: string;
  expected_session_id?: string;
}

export interface ViewOnlyDlpPolicyDto {
  block_save: boolean;
  block_print: boolean;
  block_context_menu: boolean;
  block_clipboard: boolean;
  block_drag_drop: boolean;
  block_selection: boolean;
  devtools_disabled: boolean;
  zeroize_on_close: boolean;
  zero_disk_writes: boolean;
}

export interface ViewOnlyDocumentDescriptorDto {
  document_session_id: string;
  workspace_id: string;
  resource_id: string;
  display_name: string;
  virtual_path: string;
  mime_type: string;
  format: ViewOnlyFormat;
  renderer_kind: "pdfjs_canvas" | "webgl_canvas" | string;
  byte_length: number;
  plaintext_sha256: string;
  access_mode: CapabilityAccessMode;
  watermark_required: boolean;
  watermark_label?: string;
  dlp_policy: ViewOnlyDlpPolicyDto;
}

export interface CloseViewOnlyDocumentResponseDto {
  document_session_id: string;
  closed: boolean;
  viewer_session_cleared: boolean;
  purged_targets: number;
  remaining_open_sessions: number;
  remaining_viewer_sessions: number;
  zero_filesystem_writes: boolean;
  zero_storage_sync_events: boolean;
}

const EXTENSION_TO_FORMAT: Record<string, ViewOnlyFormat> = {
  pdf: "pdf",
  png: "png",
  jpg: "jpeg",
  jpeg: "jpeg",
  webp: "webp",
};

const MIME_TO_FORMAT: Record<string, ViewOnlyFormat> = {
  "application/pdf": "pdf",
  "image/png": "png",
  "image/jpeg": "jpeg",
  "image/jpg": "jpeg",
  "image/webp": "webp",
};

/**
 * Returns `true` if a document's filename/virtual path and MIME hint agree on one of
 * the strictly allowed view-only formats (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`).
 *
 * Rejects empty-stem dotfiles (e.g., `.pdf`) and mismatched pairs (e.g., `report.pdf`
 * paired with `image/png`). Rust always re-validates extension, MIME hint, and payload
 * magic bytes authoritatively before streaming any bytes over binary IPC.
 */
export function isSupportedViewOnlyDocument(
  filenameOrPath: string,
  mimeHint: string,
): boolean {
  const baseName = filenameOrPath.split(/[\\/]/).pop()?.trim() ?? "";
  const dotIdx = baseName.lastIndexOf(".");
  if (dotIdx <= 0 || dotIdx === baseName.length - 1) {
    return false;
  }
  const ext = baseName.slice(dotIdx + 1).toLowerCase();
  const normalizedMime = (mimeHint.split(";")[0] ?? "").trim().toLowerCase();
  const extFormat = EXTENSION_TO_FORMAT[ext];
  const mimeFormat = MIME_TO_FORMAT[normalizedMime];
  return extFormat !== undefined && extFormat === mimeFormat;
}

/**
 * Fetches verified non-secret descriptor metadata and DLP policy for an active
 * Rust-side document session before initiating binary IPC transfer.
 */
export function openViewOnlyDescriptor(
  request: ViewOnlyDocumentRequest,
): Promise<ViewOnlyDocumentDescriptorDto> {
  return invoke<ViewOnlyDocumentDescriptorDto>("open_view_only_descriptor", {
    request,
  });
}

/**
 * Fetches decrypted view-only document bytes strictly as raw binary `ArrayBuffer`
 * bytes over Tauri IPC (`tauri::ipc::Response`), returning a scrubbable `Uint8Array`.
 */
export async function fetchViewOnlyPayload(
  request: ViewOnlyDocumentRequest,
): Promise<Uint8Array> {
  const raw = await invoke<ArrayBuffer | Uint8Array>("fetch_view_only_payload", {
    request,
  });
  if (raw instanceof Uint8Array) {
    return raw;
  }
  if (raw instanceof ArrayBuffer) {
    return new Uint8Array(raw);
  }
  throw new Error(
    "Security policy violation: expected raw binary ArrayBuffer from fetch_view_only_payload",
  );
}

/**
 * Closes the view-only document session in Rust, clearing `ViewerState` and
 * triggering immediate `PurgeRegistry::on_file_close()` zeroization with zero
 * filesystem or storage backend writes.
 */
export function closeViewOnlyDocument(
  request: ViewOnlyDocumentRequest,
): Promise<CloseViewOnlyDocumentResponseDto> {
  return invoke<CloseViewOnlyDocumentResponseDto>("close_view_only_document", {
    request,
  });
}
