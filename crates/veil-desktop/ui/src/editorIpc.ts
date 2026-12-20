/**
 * Typed zero-knowledge IPC client for the Veil embedded document editor runtime (#36).
 *
 * Security Invariants (ADR-001; HLR §5, §6):
 * - Zero `<iframe>` elements, zero `fetch()` / `XMLHttpRequest` / `WebSocket` calls.
 * - All loopback/IPC transport supervision, format routing, OOXML ZIP/XML serialization,
 *   and `SecretBuffer` zeroization live strictly inside Rust `EditorRuntimeManager`.
 * - Only verified `Editable` sessions with editable formats (`.txt`, `.docx`, `.xlsx`,
 *   `.pptx`) are accepted by the Rust runtime; view-only formats and `ViewOnly`
 *   capabilities fail closed.
 */

import { invoke } from "@tauri-apps/api/core";

export type EditorRuntimeHealth =
  | "stopped"
  | "starting"
  | "healthy"
  | "degraded"
  | "recovering"
  | "failed";

export type EditableDocumentFormat =
  | "txt"
  | "markdown"
  | "docx"
  | "xlsx"
  | "pptx";

export interface EditorPersistenceHardeningDto {
  disable_autosave: boolean;
  disable_backups: boolean;
  disable_lockfiles: boolean;
  disable_crash_recovery_dumps: boolean;
  disable_recent_files: boolean;
}

export interface EditorHealthDto {
  backend_kind: string;
  health: EditorRuntimeHealth;
  bound_endpoint?: string;
  pid?: number;
  external_network_disabled: boolean;
  disk_persistence_disabled: boolean;
  persistence_hardening?: EditorPersistenceHardeningDto;
  restart_count: number;
  max_restarts: number;
  active_editor_sessions: number;
  detail: string;
  last_teardown_reason?: string;
}

export interface DocxDocument {
  paragraphs: string[];
}

export interface XlsxSheet {
  name: string;
  rows: string[][];
}

export interface XlsxDocument {
  sheets: XlsxSheet[];
}

export interface PptxSlide {
  title: string;
  body: string;
}

export interface PptxDocument {
  slides: PptxSlide[];
}

export type EditableDocumentContent =
  | { format: "txt"; text: string }
  | { format: "markdown"; text: string }
  | ({ format: "docx" } & DocxDocument)
  | ({ format: "xlsx" } & XlsxDocument)
  | ({ format: "pptx" } & PptxDocument);

export interface EditorBufferDto {
  document_session_id: string;
  workspace_id: string;
  resource_id: string;
  original_filename: string;
  virtual_path: string;
  format: EditableDocumentFormat;
  revision: number;
  dirty: boolean;
  plaintext_bytes: number;
  plaintext_sha256: string;
  opened_at: string;
  modified_at: string;
  runtime: EditorHealthDto;
  content: EditableDocumentContent;
}

export type EditorEditOperation =
  | { op: "replace_text"; text: string }
  | { op: "set_docx_paragraphs"; paragraphs: string[] }
  | { op: "update_docx_paragraph"; index: number; text: string }
  | { op: "append_docx_paragraph"; text: string }
  | { op: "delete_docx_paragraph"; index: number }
  | {
      op: "set_xlsx_cell";
      sheet_index: number;
      row: number;
      col: number;
      value: string;
    }
  | { op: "add_xlsx_sheet"; name: string }
  | { op: "set_pptx_slide"; slide_index: number; title: string; body: string }
  | { op: "add_pptx_slide"; title: string; body: string }
  | { op: "delete_pptx_slide"; slide_index: number };

export interface EditorOpenSessionRequest {
  document_session_id: string;
  expected_session_id?: string;
  read_only?: boolean;
}

export interface EditorGetBufferRequest {
  document_session_id: string;
}

export interface EditorApplyEditRequest {
  document_session_id: string;
  operation: EditorEditOperation;
}

export interface EditorCloseSessionRequest {
  document_session_id: string;
}

export interface EditorCloseSessionResponseDto {
  document_session_id: string;
  closed: boolean;
  purged_targets: number;
  remaining_editor_sessions: number;
}

const EDITABLE_EXTENSIONS = new Set([
  "txt",
  "md",
  "markdown",
  "csv",
  "json",
  "docx",
  "xlsx",
  "pptx",
]);

export function isEditableDocumentFilename(filename: string): boolean {
  if (/[\u0000-\u001F\u007F-\u009F]/.test(filename)) {
    return false;
  }
  const trimmed = filename.trim();
  const baseName = trimmed
    .slice(Math.max(trimmed.lastIndexOf("/"), trimmed.lastIndexOf("\\")) + 1)
    .trim();
  const lastDot = baseName.lastIndexOf(".");
  if (lastDot <= 0 || lastDot === baseName.length - 1) {
    return false;
  }
  const stem = baseName.slice(0, lastDot);
  if (stem.replace(/[\s.]/g, "").length === 0) {
    return false;
  }
  const ext = baseName.slice(lastDot + 1).toLowerCase();
  return EDITABLE_EXTENSIONS.has(ext);
}

export function editorOpenSession(
  request: EditorOpenSessionRequest,
): Promise<EditorBufferDto> {
  return invoke<EditorBufferDto>("editor_open_session", { request });
}

export function editorHealth(): Promise<EditorHealthDto> {
  return invoke<EditorHealthDto>("editor_health");
}

export function editorGetBuffer(
  request: EditorGetBufferRequest,
): Promise<EditorBufferDto> {
  return invoke<EditorBufferDto>("editor_get_buffer", { request });
}

export function editorApplyEdit(
  request: EditorApplyEditRequest,
): Promise<EditorBufferDto> {
  return invoke<EditorBufferDto>("editor_apply_edit", { request });
}

export function editorCloseSession(
  request: EditorCloseSessionRequest,
): Promise<EditorCloseSessionResponseDto> {
  return invoke<EditorCloseSessionResponseDto>("editor_close_session", {
    request,
  });
}
