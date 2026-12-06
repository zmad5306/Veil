/**
 * Typed Tauri IPC client for Rust-assembled, server-verified dynamic watermark
 * specifications (Issue #44).
 *
 * Security Invariants:
 * - Watermark identity, active client IP, policy label, and authoritative UTC
 *   baseline are retrieved exclusively from Rust (`get_document_watermark_spec`)
 *   rather than mutable frontend state.
 * - Zero ambient network calls (`fetch`, `XMLHttpRequest`, `WebSocket`) exist here.
 */

import { invoke } from "@tauri-apps/api/core";
import type { CapabilityAccessMode } from "./ipc";

export interface GetDocumentWatermarkSpecRequest {
  document_session_id: string;
  force_refresh?: boolean;
}

export interface WatermarkSpecDto {
  document_session_id: string;
  workspace_id: string;
  resource_id: string;
  claim_id: string;
  access_mode: CapabilityAccessMode;
  watermark_required: boolean;
  watermark_label?: string;
  user_id: string;
  username: string;
  session_id: string;
  client_ip: string;
  observed_client_ip?: string;
  server_time_utc: string;
  server_time_utc_ms: number;
  opened_at: string;
  claim_expires_at: string;
  server_verified: boolean;
}

export interface ReportWatermarkFailClosedRequest {
  document_session_id: string;
  reason: string;
}

export function getDocumentWatermarkSpec(
  request: GetDocumentWatermarkSpecRequest,
): Promise<WatermarkSpecDto> {
  return invoke<WatermarkSpecDto>("get_document_watermark_spec", { request });
}

export function reportWatermarkFailClosed(
  request: ReportWatermarkFailClosedRequest,
): Promise<void> {
  return invoke<void>("report_watermark_fail_closed", { request });
}
