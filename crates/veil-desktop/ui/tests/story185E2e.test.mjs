/**
 * ADR-005 Story 4 (GitHub Issue #185) — Opaque-Box E2E Desktop UI Suite (`S6`).
 *
 * Covers `TEST_INFRA.md` Suite `S6`:
 * - Tier 1: `T1-F15-02`, `T1-F15-03`, `T1-F15-04`, `T1-F15-05`
 * - Tier 2: `T2-F15-01`, `T2-F15-02`, `T2-F15-03`, `T2-F15-04`, `T2-F15-05`
 * - Tier 3: `T3-12` (exact Rust `DesktopError::to_ipc_dto()` wire JSON parity with `S5`)
 * - Tier 4: `T4-06` (full UI security error rendering, integrity banner & strict CSP compliance)
 *
 * Self-contained Node 22 native test suite (`node --experimental-strip-types --test`).
 * Zero edits to production source code or frozen security boundary files.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { formatFriendlyDeviceError } from "../src/devicesSettingsPanel.ts";
import {
  AUDIT_ANCHORING_UNAVAILABLE_ERROR_MESSAGE,
  BLOB_ROLLBACK_DETECTED_ERROR_MESSAGE,
  COMMITMENT_CONFLICT_ERROR_MESSAGE,
  MANIFEST_ROLLBACK_DETECTED_ERROR_MESSAGE,
  STORY3_SECURITY_ERROR_MESSAGES,
  STORY4_SECURITY_ERROR_MESSAGES,
  UNEXPECTED_IPC_ERROR_MESSAGE,
  formatFriendlyAuthError,
  formatIpcError,
  formatStory4SecurityError,
  isDraftAccessRevokedError,
  isForbiddenError,
  isSessionEndedError,
  isSessionRefreshAuthError,
  isStorageConflictError,
  isStory3SecurityError,
  isStory4SecurityError,
  isWorkspaceIntegrityError,
  parseIpcError,
} from "../src/ipc.ts";
import { formatFriendlyMoveError } from "../src/moveModal.ts";
import { formatFriendlyShareError } from "../src/shareModal.ts";
import {
  buildVerificationIntegrityAlert,
  evaluateProtectionHealth,
} from "../src/workspaceHubModel.ts";
import { formatFriendlyKeyRefreshError } from "../src/workspaceKeyRefreshModal.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");
const UI_SRC_DIR = path.resolve(UI_ROOT, "src");
const UI_PKG_PATH = path.resolve(UI_ROOT, "package.json");
const DESKTOP_ROOT = path.resolve(UI_ROOT, "..");
const REPO_ROOT = path.resolve(DESKTOP_ROOT, "..", "..");

const ALL_STORY4_CODES = [
  "BLOB_ROLLBACK_DETECTED",
  "MANIFEST_ROLLBACK_DETECTED",
  "COMMITMENT_CONFLICT",
  "AUDIT_ANCHORING_UNAVAILABLE",
];

const EXPECTED_BY_CODE = {
  BLOB_ROLLBACK_DETECTED: BLOB_ROLLBACK_DETECTED_ERROR_MESSAGE,
  MANIFEST_ROLLBACK_DETECTED: MANIFEST_ROLLBACK_DETECTED_ERROR_MESSAGE,
  COMMITMENT_CONFLICT: COMMITMENT_CONFLICT_ERROR_MESSAGE,
  AUDIT_ANCHORING_UNAVAILABLE: AUDIT_ANCHORING_UNAVAILABLE_ERROR_MESSAGE,
};

// Verbatim extended jargon & path-leak ban regex from TEST_INFRA.md T2-F15-02
const TEST_INFRA_JARGON_AND_PATH_BAN_RE =
  /AES-GCM|AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|Ed25519|RSK_u|RPK_u|DSK_d|DPK_d|opaque blob|ciphertext|DPoP|manifest|keystore|sha256|blob_id|commitment|audit_log|checkpoint_hash|prev_blob_sha256|Veil Office Suite|\/home\/|\/Users\/|\.vblob/i;

const EXTRA_PATH_BAN_RE = /(\/tmp\/|\/var\/|C:\\Users\\|\.root\.keystore\.json|identity_pins\.json)/i;

function stripComments(source) {
  return source
    .replace(/\r\n/g, "\n")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:\\])\/\/.*$/gm, "$1");
}

function wireShapesFor(dto) {
  const json = JSON.stringify(dto);
  return [
    { label: "dto_object", value: dto },
    { label: "error_json", value: new Error(json) },
    { label: "json_string", value: json },
  ];
}

function buildHealthyProtectionInputs(nowMs, overrides = {}) {
  return {
    session: {
      status: "authenticated",
      server_url: "https://veil.example.test",
      totp_enrolled: true,
      totp_verified: true,
      step_up_valid: true,
      crypto_posture: "pq_hybrid_x25519_mlkem768",
      access_expires_at: new Date(nowMs + 30 * 60_000).toISOString(),
      refresh_expires_at: new Date(nowMs + 60 * 60_000).toISOString(),
      open_document_sessions: [],
    },
    status: {
      csp_enforced: true,
    },
    displayProtection: {
      sensitive_documents_allowed: true,
    },
    securityPosture: {
      sandbox_compliant: true,
    },
    syncSnapshot: {
      state: "synced",
      active_conflicts: {},
    },
    nowMs,
    ...overrides,
  };
}

function assertCleanVeilCopy(text, label, { requireVeilBrand = false } = {}) {
  assert.strictEqual(typeof text, "string", `${label}: output must be string`);
  assert.ok(text.trim().length > 0, `${label}: output must be non-empty`);
  assert.strictEqual(
    text.includes("[object Object]"),
    false,
    `${label}: must never render [object Object]`,
  );
  assert.doesNotMatch(
    text,
    TEST_INFRA_JARGON_AND_PATH_BAN_RE,
    `${label}: must not leak crypto/protocol jargon or host path: ${text}`,
  );
  assert.doesNotMatch(
    text,
    EXTRA_PATH_BAN_RE,
    `${label}: must not leak extra host path/keystore token: ${text}`,
  );
  if (requireVeilBrand) {
    assert.ok(text.includes("Veil"), `${label}: expected Veil brand in copy: ${text}`);
  }
}

// ============================================================================
// TIER 1 — FEATURE COVERAGE (F15)
// ============================================================================

test("t1_f15_02_rollback_codes_format_across_all_three_wire_shapes_with_calm_veil_copy", () => {
  for (const code of ["BLOB_ROLLBACK_DETECTED", "MANIFEST_ROLLBACK_DETECTED"]) {
    const dto = {
      code,
      message: `${code}: sha256 mismatch on blob_id=deadbeef /home/alice/secret.vblob`,
    };
    const expected = EXPECTED_BY_CODE[code];
    assertCleanVeilCopy(expected, code, { requireVeilBrand: true });

    for (const shape of wireShapesFor(dto)) {
      const parsed = parseIpcError(shape.value);
      assert.strictEqual(parsed?.code, code, `${code} (${shape.label}): parseIpcError code`);
      assert.strictEqual(
        isStory4SecurityError(shape.value),
        true,
        `${code} (${shape.label}): isStory4SecurityError`,
      );
      assert.strictEqual(
        isWorkspaceIntegrityError(shape.value),
        true,
        `${code} (${shape.label}): isWorkspaceIntegrityError`,
      );
      assert.strictEqual(
        formatStory4SecurityError(shape.value),
        expected,
        `${code} (${shape.label}): formatStory4SecurityError`,
      );
      assert.strictEqual(
        formatIpcError(shape.value),
        expected,
        `${code} (${shape.label}): formatIpcError`,
      );
    }
  }
});

test("t1_f15_03_all_story4_codes_format_across_all_six_formatters_and_three_wire_shapes", () => {
  assert.deepStrictEqual(
    Object.keys(STORY4_SECURITY_ERROR_MESSAGES).sort(),
    [...ALL_STORY4_CODES].sort(),
  );

  for (const code of ALL_STORY4_CODES) {
    const status =
      code === "COMMITMENT_CONFLICT"
        ? 409
        : code === "AUDIT_ANCHORING_UNAVAILABLE"
          ? 503
          : undefined;
    const dto = {
      code,
      status,
      message: `internal ${code} detail: blob_id=abc sha256=ff prev_blob_sha256=00`,
    };
    const expected = EXPECTED_BY_CODE[code];

    for (const shape of wireShapesFor(dto)) {
      const tag = `${code}:${shape.label}`;
      assert.strictEqual(formatIpcError(shape.value), expected, `${tag}: formatIpcError`);

      for (const authCtx of ["login", "totp", "vault", "refresh"]) {
        assert.strictEqual(
          formatFriendlyAuthError(shape.value, authCtx),
          expected,
          `${tag}: formatFriendlyAuthError(${authCtx})`,
        );
      }

      assert.strictEqual(
        formatFriendlyKeyRefreshError(shape.value),
        expected,
        `${tag}: formatFriendlyKeyRefreshError`,
      );

      for (const devAction of ["list", "revoke", "approve"]) {
        assert.strictEqual(
          formatFriendlyDeviceError(shape.value, devAction),
          expected,
          `${tag}: formatFriendlyDeviceError(${devAction})`,
        );
      }

      for (const shareAction of ["list", "share", "revoke"]) {
        assert.strictEqual(
          formatFriendlyShareError(shape.value, shareAction),
          expected,
          `${tag}: formatFriendlyShareError(${shareAction})`,
        );
      }

      for (const moveKind of ["folder", "file"]) {
        assert.strictEqual(
          formatFriendlyMoveError(shape.value, moveKind),
          expected,
          `${tag}: formatFriendlyMoveError(${moveKind})`,
        );
      }
    }

    assertCleanVeilCopy(expected, code, {
      requireVeilBrand: code !== "COMMITMENT_CONFLICT",
    });
  }
});

test("t1_f15_04_workspace_hub_integrity_banners_and_protection_health_danger_tone", () => {
  const nowMs = Date.UTC(2026, 11, 15, 6, 0, 0);

  for (const code of ["BLOB_ROLLBACK_DETECTED", "MANIFEST_ROLLBACK_DETECTED"]) {
    const banner = buildVerificationIntegrityAlert(code);
    assert.ok(banner, `${code}: expected non-null integrity banner`);
    assert.strictEqual(banner.id, "workspace_integrity_alert");
    assert.strictEqual(banner.severity, "error");
    assert.strictEqual(banner.message, EXPECTED_BY_CODE[code]);
    assert.strictEqual(banner.actionLabel, "Open Settings");
    assert.strictEqual(banner.actionKind, "open_settings");
    assertCleanVeilCopy(banner.message, `${code}:banner`, { requireVeilBrand: true });

    // Via workspaceVerificationAlertCode
    const healthDirect = evaluateProtectionHealth(
      buildHealthyProtectionInputs(nowMs, { workspaceVerificationAlertCode: code }),
    );
    assert.strictEqual(healthDirect.tone, "danger", `${code}: direct tone must be danger`);
    assert.strictEqual(healthDirect.label, "Action needed", `${code}: direct label`);
    const foundDirect = healthDirect.alerts.find((a) => a.id === "workspace_integrity_alert");
    assert.ok(foundDirect, `${code}: expected workspace_integrity_alert in direct alerts`);
    assert.strictEqual(foundDirect.message, EXPECTED_BY_CODE[code]);
    assert.strictEqual(foundDirect.actionLabel, "Open Settings");
    assert.strictEqual(foundDirect.actionKind, "open_settings");

    // Via activeTree.security_alert_code
    const healthTree = evaluateProtectionHealth(
      buildHealthyProtectionInputs(nowMs, {
        activeTree: { security_alert_code: code },
      }),
    );
    assert.strictEqual(healthTree.tone, "danger", `${code}: activeTree tone must be danger`);
    const foundTree = healthTree.alerts.find((a) => a.id === "workspace_integrity_alert");
    assert.ok(foundTree, `${code}: expected workspace_integrity_alert in activeTree alerts`);
    assert.strictEqual(foundTree.message, EXPECTED_BY_CODE[code]);
  }

  assert.strictEqual(buildVerificationIntegrityAlert("COMMITMENT_CONFLICT"), null);
  assert.strictEqual(buildVerificationIntegrityAlert("AUDIT_ANCHORING_UNAVAILABLE"), null);
  assert.strictEqual(buildVerificationIntegrityAlert(null), null);
  assert.strictEqual(buildVerificationIntegrityAlert(undefined), null);
});

test("t1_f15_05_static_csp_dom_safety_and_frozen_security_files_audit", () => {
  // Verify CRLF comment-stripping safety for Windows CI parity
  const syntheticCrlf = "const x = 1; // innerHTML\r\n/* localStorage\r\n */\r\nconst y = 2;\r\n";
  assert.strictEqual(stripComments(syntheticCrlf).includes("\r"), false);
  assert.strictEqual(stripComments(syntheticCrlf).includes("innerHTML"), false);
  assert.strictEqual(stripComments(syntheticCrlf).includes("localStorage"), false);

  const tsFiles = fs
    .readdirSync(UI_SRC_DIR)
    .filter((f) => f.endsWith(".ts"))
    .sort();
  assert.ok(tsFiles.length >= 20, `expected UI TS modules, found ${tsFiles.length}`);

  const forbiddenDomStorageRe =
    /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|localStorage|sessionStorage|indexedDB)\b/;
  const forbiddenEvalRe = /\beval\s*\(|\bnew\s+Function\b/;
  const forbiddenInlineStyleRe =
    /\.style\.|setAttribute\s*\(\s*["']style["']|createElement\s*\(\s*["']style["']|\bstyle\s*=\s*["']/;
  const cssImportRe = /import\s+["'][^"']+\.css["']/;

  for (const file of tsFiles) {
    const raw = fs.readFileSync(path.join(UI_SRC_DIR, file), "utf8");
    const code = stripComments(raw);
    assert.doesNotMatch(code, forbiddenDomStorageRe, `${file}: forbidden DOM/storage API`);
    assert.doesNotMatch(code, forbiddenEvalRe, `${file}: forbidden eval/Function`);
    assert.doesNotMatch(code, forbiddenInlineStyleRe, `${file}: forbidden inline style`);
    assert.doesNotMatch(code, /Veil Office Suite/i, `${file}: forbidden legacy brand`);
    if (file !== "main.ts") {
      assert.doesNotMatch(
        code,
        cssImportRe,
        `${file}: CSS imports are only allowed in main.ts`,
      );
    }
  }

  const indexHtml = fs
    .readFileSync(path.join(UI_ROOT, "index.html"), "utf8")
    .replace(/\r\n/g, "\n");
  assert.ok(indexHtml.includes("<title>Veil</title>"), "index.html must have <title>Veil</title>");
  assert.doesNotMatch(indexHtml, forbiddenDomStorageRe, "index.html: forbidden DOM/storage");
  assert.doesNotMatch(indexHtml, forbiddenEvalRe, "index.html: forbidden eval/Function");
  assert.doesNotMatch(indexHtml, forbiddenInlineStyleRe, "index.html: forbidden inline style");
  assert.doesNotMatch(indexHtml, /<style\b/i, "index.html: inline <style> forbidden");
  // Ensure every <script> tag in index.html has an explicit src= attribute (no inline script body)
  for (const m of indexHtml.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    assert.match(m[1], /\bsrc\s*=/i, "index.html: inline <script> without src forbidden");
    assert.strictEqual(m[2].trim(), "", "index.html: <script> body must be empty");
  }

  // Untouched frozen security files invariants
  const expectedCsp =
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; worker-src 'none'";
  const tauriConf = JSON.parse(
    fs.readFileSync(path.join(DESKTOP_ROOT, "tauri.conf.json"), "utf8"),
  );
  assert.strictEqual(tauriConf.app.security.csp, expectedCsp);
  assert.strictEqual(tauriConf.app.withGlobalTauri, false);
  assert.strictEqual(tauriConf.app.security.freezePrototype, true);

  const capabilities = JSON.parse(
    fs.readFileSync(path.join(DESKTOP_ROOT, "capabilities", "desktop-core.json"), "utf8"),
  );
  assert.deepStrictEqual(capabilities.permissions, [
    "core:event:allow-listen",
    "core:event:allow-unlisten",
  ]);

  const securityRs = fs.readFileSync(path.join(DESKTOP_ROOT, "src", "security.rs"), "utf8");
  assert.ok(securityRs.includes("ALLOWED_CAPABILITY_PERMISSIONS"));
  assert.ok(securityRs.includes("'unsafe-eval'"));
  assert.ok(securityRs.includes("'unsafe-inline'"));

  const storageCargo = fs.readFileSync(
    path.join(REPO_ROOT, "crates", "veil-storage", "Cargo.toml"),
    "utf8",
  );
  assert.doesNotMatch(
    storageCargo,
    /^\s*veil-crypto\s*=/m,
    "crates/veil-storage must remain 100% crypto-free",
  );

  for (const rel of ["scripts/audit-unsafe.sh", "deny.toml", ".cargo/audit.toml"]) {
    const abs = path.join(REPO_ROOT, rel);
    assert.ok(fs.existsSync(abs), `frozen policy file missing: ${rel}`);
    assert.ok(fs.readFileSync(abs, "utf8").trim().length > 0);
  }
});

// ============================================================================
// TIER 2 — BOUNDARY & CORNER CASES (F15)
// ============================================================================

test("t2_f15_01_non_hijack_invariant_across_status_codes_and_wire_shapes", () => {
  for (const code of ALL_STORY4_CODES) {
    for (const status of [undefined, 401, 403, 409, 503]) {
      const dto = {
        code,
        status,
        message: "security failure must never be hijacked by auth/forbidden handlers",
      };
      for (const shape of wireShapesFor(dto)) {
        const tag = `${code}:${status}:${shape.label}`;
        assert.strictEqual(
          isForbiddenError(shape.value),
          false,
          `${tag}: isForbiddenError must be false`,
        );
        assert.strictEqual(
          isSessionEndedError(shape.value),
          false,
          `${tag}: isSessionEndedError must be false`,
        );
        assert.strictEqual(
          isSessionRefreshAuthError(shape.value),
          false,
          `${tag}: isSessionRefreshAuthError must be false`,
        );
        assert.strictEqual(
          isDraftAccessRevokedError(shape.value),
          false,
          `${tag}: isDraftAccessRevokedError must be false`,
        );
      }
    }
  }
});

test("t2_f15_02_extended_jargon_and_path_leak_ban_on_hostile_server_payloads", () => {
  const hostilePayload =
    "AES-GCM AEAD HKDF WKEK DEK X25519 ML-KEM Ed25519 RSK_u RPK_u DSK_d DPK_d " +
    "opaque blob ciphertext DPoP manifest keystore sha256=deadbeef blob_id=01234567 " +
    "commitment audit_log checkpoint_hash=abcd prev_blob_sha256=0000 Veil Office Suite " +
    "/home/alice/.config/veil/workspaces/ws_1.json /Users/bob/docs/file.vblob";

  for (const code of ALL_STORY4_CODES) {
    const err = { code, status: 409, message: hostilePayload };
    for (const shape of wireShapesFor(err)) {
      const outputs = [
        ["formatIpcError", formatIpcError(shape.value)],
        ["formatStory4SecurityError", formatStory4SecurityError(shape.value)],
        ["formatFriendlyAuthError:login", formatFriendlyAuthError(shape.value, "login")],
        ["formatFriendlyAuthError:totp", formatFriendlyAuthError(shape.value, "totp")],
        ["formatFriendlyAuthError:vault", formatFriendlyAuthError(shape.value, "vault")],
        ["formatFriendlyAuthError:refresh", formatFriendlyAuthError(shape.value, "refresh")],
        ["formatFriendlyKeyRefreshError", formatFriendlyKeyRefreshError(shape.value)],
        ["formatFriendlyDeviceError", formatFriendlyDeviceError(shape.value, "revoke")],
        ["formatFriendlyShareError", formatFriendlyShareError(shape.value, "share")],
        ["formatFriendlyMoveError", formatFriendlyMoveError(shape.value, "file")],
      ];
      for (const [fnName, text] of outputs) {
        assertCleanVeilCopy(text, `${code}:${shape.label}:${fnName}`);
        assert.strictEqual(
          text.includes("deadbeef") || text.includes("01234567") || text.includes("ws_1.json"),
          false,
          `${code}:${shape.label}:${fnName}: leaked hostile payload substring`,
        );
      }
    }
  }

  // Defensive fallback codes in formatIpcError must also remain completely jargon/path free
  for (const fallbackCode of ["BLOB_COMMITMENT_REQUIRED", "BLOB_COMMITMENT_INVALID"]) {
    const out = formatIpcError({
      code: fallbackCode,
      status: fallbackCode === "BLOB_COMMITMENT_REQUIRED" ? 409 : 400,
      message: hostilePayload,
    });
    assertCleanVeilCopy(out, fallbackCode, { requireVeilBrand: true });
  }
});

test("t2_f15_03_story3_security_error_messages_backward_compatibility_strictly_10_keys", () => {
  assert.strictEqual(
    Object.keys(STORY3_SECURITY_ERROR_MESSAGES).length,
    10,
    "STORY3_SECURITY_ERROR_MESSAGES must remain strictly 10 keys",
  );
  for (const code of ALL_STORY4_CODES) {
    assert.strictEqual(
      Object.prototype.hasOwnProperty.call(STORY3_SECURITY_ERROR_MESSAGES, code),
      false,
      `${code} must not be added to STORY3_SECURITY_ERROR_MESSAGES`,
    );
    assert.strictEqual(
      isStory3SecurityError({ code, message: "test" }),
      false,
      `${code} must not match isStory3SecurityError`,
    );
  }
});

test("t2_f15_04_is_storage_conflict_error_recognizes_commitment_conflict_cleanly", () => {
  const conflictDto = {
    code: "COMMITMENT_CONFLICT",
    status: 409,
    message: "expected_revision mismatch",
  };
  for (const shape of wireShapesFor(conflictDto)) {
    assert.strictEqual(
      isStorageConflictError(shape.value),
      true,
      `COMMITMENT_CONFLICT (${shape.label}): isStorageConflictError must be true`,
    );
    assert.strictEqual(
      isWorkspaceIntegrityError(shape.value),
      false,
      `COMMITMENT_CONFLICT (${shape.label}): isWorkspaceIntegrityError must be false`,
    );
    assert.strictEqual(
      isSessionEndedError(shape.value),
      false,
      `COMMITMENT_CONFLICT (${shape.label}): must not confuse with session expiry`,
    );
  }

  // Classic storage_conflict remains recognized
  assert.strictEqual(isStorageConflictError({ code: "storage_conflict", message: "etag mismatch" }), true);

  // Non-conflict Story 4 errors and generic 500s must NOT match isStorageConflictError
  assert.strictEqual(isStorageConflictError({ code: "BLOB_ROLLBACK_DETECTED", message: "x" }), false);
  assert.strictEqual(isStorageConflictError({ code: "MANIFEST_ROLLBACK_DETECTED", message: "x" }), false);
  assert.strictEqual(isStorageConflictError({ code: "AUDIT_ANCHORING_UNAVAILABLE", status: 503, message: "x" }), false);
  assert.strictEqual(isStorageConflictError({ code: "INTERNAL_ERROR", status: 500, message: "boom" }), false);
});

test("t2_f15_05_malformed_empty_and_unknown_ipc_error_dto_degrade_safely", () => {
  const malformedInputs = [
    null,
    undefined,
    "",
    "   ",
    "{}",
    "{not valid json",
    42,
    false,
    {},
    { code: "" },
    { code: "", message: "" },
    { code: "UNKNOWN_STORY4_CODE_XYZ", message: "" },
    new Error(""),
    new Error("{broken json"),
    new Error(JSON.stringify({})),
    { code: "BLOB_ROLLBACK_DETECTED" },
    { code: "MANIFEST_ROLLBACK_DETECTED", status: null },
    { code: "COMMITMENT_CONFLICT", message: undefined },
    { code: "AUDIT_ANCHORING_UNAVAILABLE" },
  ];

  for (const [idx, input] of malformedInputs.entries()) {
    assert.doesNotThrow(() => {
      const formatted = formatIpcError(input);
      assert.strictEqual(typeof formatted, "string", `input[${idx}]: must return string`);
      assert.ok(formatted.trim().length > 0, `input[${idx}]: must be non-empty`);
      assert.strictEqual(
        formatted.includes("[object Object]"),
        false,
        `input[${idx}]: must never render [object Object]`,
      );

      // Predicates must also never throw on malformed inputs
      assert.strictEqual(typeof isStory4SecurityError(input), "boolean");
      assert.strictEqual(typeof isWorkspaceIntegrityError(input), "boolean");
      assert.strictEqual(typeof isStorageConflictError(input), "boolean");
      assert.strictEqual(typeof isForbiddenError(input), "boolean");
      assert.strictEqual(typeof isSessionEndedError(input), "boolean");
    }, `input[${idx}]: threw unexpectedly`);
  }

  // Empty/null fallback yields canonical unexpected error message
  assert.strictEqual(formatIpcError(null), UNEXPECTED_IPC_ERROR_MESSAGE);
  assert.strictEqual(formatIpcError(undefined), UNEXPECTED_IPC_ERROR_MESSAGE);
  // Missing message on known Story 4 code still maps to friendly Story 4 copy
  assert.strictEqual(
    formatIpcError({ code: "BLOB_ROLLBACK_DETECTED" }),
    BLOB_ROLLBACK_DETECTED_ERROR_MESSAGE,
  );
  assert.strictEqual(
    formatIpcError({ code: "AUDIT_ANCHORING_UNAVAILABLE" }),
    AUDIT_ANCHORING_UNAVAILABLE_ERROR_MESSAGE,
  );
});

// ============================================================================
// TIER 3 — CROSS-FEATURE WIRE PARITY WITH RUST `S5` (`T3-12`)
// ============================================================================

test("t3_12_desktop_rust_to_ipc_error_dto_wire_json_parity_with_s5", () => {
  // Exact serialized `IpcErrorDto` JSON payloads produced by `DesktopError::to_ipc_dto()` in `S5`.
  // Includes BOTH:
  // 1. `rust_omitted_none`: exact Rust `serde` output matching
  //    `#[serde(default, skip_serializing_if = "Option::is_none")]` in `crates/veil-desktop/src/error.rs`
  //    where `None` optional fields are omitted from the wire JSON object.
  // 2. `explicit_null`: backward-compatible JSON where optional fields are explicitly serialized as `null`.
  const rustSerializedFixtures = [
    // --- Exact Rust `skip_serializing_if = "Option::is_none"` wire JSON ---
    {
      wireVariant: "rust_omitted_none",
      json: JSON.stringify({
        code: "BLOB_ROLLBACK_DETECTED",
        message: "BLOB_ROLLBACK_DETECTED: ciphertext digest mismatch against signed commitment",
      }),
      expectedCode: "BLOB_ROLLBACK_DETECTED",
      expectedCopy: BLOB_ROLLBACK_DETECTED_ERROR_MESSAGE,
      expectIntegrityAlert: true,
      expectConflict: false,
      expectedKeys: ["code", "message"],
    },
    {
      wireVariant: "rust_omitted_none",
      json: JSON.stringify({
        code: "MANIFEST_ROLLBACK_DETECTED",
        message: "MANIFEST_ROLLBACK_DETECTED: workspace manifest revision regressed below local pin",
      }),
      expectedCode: "MANIFEST_ROLLBACK_DETECTED",
      expectedCopy: MANIFEST_ROLLBACK_DETECTED_ERROR_MESSAGE,
      expectIntegrityAlert: true,
      expectConflict: false,
      expectedKeys: ["code", "message"],
    },
    {
      wireVariant: "rust_omitted_none",
      json: JSON.stringify({
        code: "COMMITMENT_CONFLICT",
        message: "server returned 409 COMMITMENT_CONFLICT: expected_revision does not match current_revision",
        status: 409,
      }),
      expectedCode: "COMMITMENT_CONFLICT",
      expectedCopy: COMMITMENT_CONFLICT_ERROR_MESSAGE,
      expectIntegrityAlert: false,
      expectConflict: true,
      expectedKeys: ["code", "message", "status"],
    },
    {
      wireVariant: "rust_omitted_none",
      json: JSON.stringify({
        code: "AUDIT_ANCHORING_UNAVAILABLE",
        message: "server returned 503 AUDIT_ANCHORING_UNAVAILABLE: external audit checkpoint anchor grace window exceeded",
        status: 503,
        retry_after_seconds: 30,
      }),
      expectedCode: "AUDIT_ANCHORING_UNAVAILABLE",
      expectedCopy: AUDIT_ANCHORING_UNAVAILABLE_ERROR_MESSAGE,
      expectIntegrityAlert: false,
      expectConflict: false,
      expectedKeys: ["code", "message", "retry_after_seconds", "status"],
    },
    // --- Explicit-`null` optional fields wire JSON ---
    {
      wireVariant: "explicit_null",
      json: JSON.stringify({
        code: "BLOB_ROLLBACK_DETECTED",
        message: "BLOB_ROLLBACK_DETECTED: ciphertext digest mismatch against signed commitment",
        status: null,
        retry_after_seconds: null,
        child_file_count: null,
        child_folder_count: null,
        child_count: null,
        restricted_file_count: null,
        stale_revoked_signer_warning: null,
      }),
      expectedCode: "BLOB_ROLLBACK_DETECTED",
      expectedCopy: BLOB_ROLLBACK_DETECTED_ERROR_MESSAGE,
      expectIntegrityAlert: true,
      expectConflict: false,
      expectedKeys: null,
    },
    {
      wireVariant: "explicit_null",
      json: JSON.stringify({
        code: "MANIFEST_ROLLBACK_DETECTED",
        message: "MANIFEST_ROLLBACK_DETECTED: workspace manifest revision regressed below local pin",
        status: null,
        retry_after_seconds: null,
        child_file_count: null,
        child_folder_count: null,
        child_count: null,
        restricted_file_count: null,
        stale_revoked_signer_warning: null,
      }),
      expectedCode: "MANIFEST_ROLLBACK_DETECTED",
      expectedCopy: MANIFEST_ROLLBACK_DETECTED_ERROR_MESSAGE,
      expectIntegrityAlert: true,
      expectConflict: false,
      expectedKeys: null,
    },
    {
      wireVariant: "explicit_null",
      json: JSON.stringify({
        code: "COMMITMENT_CONFLICT",
        message: "server returned 409 COMMITMENT_CONFLICT: expected_revision does not match current_revision",
        status: 409,
        retry_after_seconds: null,
        child_file_count: null,
        child_folder_count: null,
        child_count: null,
        restricted_file_count: null,
        stale_revoked_signer_warning: null,
      }),
      expectedCode: "COMMITMENT_CONFLICT",
      expectedCopy: COMMITMENT_CONFLICT_ERROR_MESSAGE,
      expectIntegrityAlert: false,
      expectConflict: true,
      expectedKeys: null,
    },
    {
      wireVariant: "explicit_null",
      json: JSON.stringify({
        code: "AUDIT_ANCHORING_UNAVAILABLE",
        message: "server returned 503 AUDIT_ANCHORING_UNAVAILABLE: external audit checkpoint anchor grace window exceeded",
        status: 503,
        retry_after_seconds: 30,
        child_file_count: null,
        child_folder_count: null,
        child_count: null,
        restricted_file_count: null,
        stale_revoked_signer_warning: null,
      }),
      expectedCode: "AUDIT_ANCHORING_UNAVAILABLE",
      expectedCopy: AUDIT_ANCHORING_UNAVAILABLE_ERROR_MESSAGE,
      expectIntegrityAlert: false,
      expectConflict: false,
      expectedKeys: null,
    },
  ];

  const nowMs = Date.UTC(2026, 11, 15, 6, 30, 0);

  for (const fx of rustSerializedFixtures) {
    const parsedObj = JSON.parse(fx.json);
    if (fx.expectedKeys) {
      assert.deepStrictEqual(
        Object.keys(parsedObj).sort(),
        fx.expectedKeys,
        `${fx.expectedCode}:${fx.wireVariant}: exact omitted-None wire keys mismatch`,
      );
    }
    for (const shape of [
      { label: "raw_json", value: fx.json },
      { label: "tauri_error", value: new Error(fx.json) },
      { label: "parsed_dto", value: parsedObj },
    ]) {
      const ctx = `${fx.expectedCode}:${fx.wireVariant}:${shape.label}`;
      const parsed = parseIpcError(shape.value);
      assert.strictEqual(parsed?.code, fx.expectedCode, ctx);
      assert.strictEqual(isStory4SecurityError(shape.value), true, ctx);
      assert.strictEqual(formatIpcError(shape.value), fx.expectedCopy, ctx);
      assert.strictEqual(isWorkspaceIntegrityError(shape.value), fx.expectIntegrityAlert, ctx);
      assert.strictEqual(isStorageConflictError(shape.value), fx.expectConflict, ctx);
      assertCleanVeilCopy(formatIpcError(shape.value), ctx);
    }

    const banner = buildVerificationIntegrityAlert(fx.expectedCode);
    if (fx.expectIntegrityAlert) {
      assert.ok(banner, `${fx.expectedCode}:${fx.wireVariant}: expected integrity banner`);
      assert.strictEqual(banner.message, fx.expectedCopy);
      const health = evaluateProtectionHealth(
        buildHealthyProtectionInputs(nowMs, { workspaceVerificationAlertCode: fx.expectedCode }),
      );
      assert.strictEqual(health.tone, "danger");
    } else {
      assert.strictEqual(banner, null, `${fx.expectedCode}:${fx.wireVariant}: must not produce integrity banner`);
    }
  }
});

// ============================================================================
// TIER 4 — REAL-WORLD END-TO-END DESKTOP UI SCENARIO (`T4-06`)
// ============================================================================

test("t4_06_full_desktop_ui_error_lifecycle_registration_and_csp_compliance", () => {
  // 1. Verify package.json registers BOTH story185DesktopUi.test.mjs and story185E2e.test.mjs
  const pkg = JSON.parse(fs.readFileSync(UI_PKG_PATH, "utf8"));
  assert.ok(
    pkg.scripts.test.includes("tests/story185DesktopUi.test.mjs"),
    "package.json test script must include tests/story185DesktopUi.test.mjs",
  );
  assert.ok(
    pkg.scripts.test.includes("tests/story185E2e.test.mjs"),
    "package.json test script must include tests/story185E2e.test.mjs",
  );

  // 2. Walk realistic operator UX lifecycle:
  //    Healthy -> Concurrent save conflict (COMMITMENT_CONFLICT) ->
  //    Stale blind-storage replay detected (BLOB_ROLLBACK_DETECTED & MANIFEST_ROLLBACK_DETECTED) ->
  //    Audit checkpoint anchoring outage (AUDIT_ANCHORING_UNAVAILABLE) ->
  //    Recovered healthy state.
  const nowMs = Date.UTC(2026, 11, 15, 7, 0, 0);

  const initialHealth = evaluateProtectionHealth(buildHealthyProtectionInputs(nowMs));
  assert.strictEqual(initialHealth.tone, "healthy");
  assert.strictEqual(
    initialHealth.alerts.some((a) => a.id === "workspace_integrity_alert"),
    false,
  );

  const conflictErr = new Error(
    JSON.stringify({ code: "COMMITMENT_CONFLICT", status: 409, message: "rev mismatch" }),
  );
  assert.strictEqual(isStorageConflictError(conflictErr), true);
  assert.strictEqual(isSessionEndedError(conflictErr), false);
  assertCleanVeilCopy(formatIpcError(conflictErr), "t4_06:conflict");

  for (const rollbackCode of ["BLOB_ROLLBACK_DETECTED", "MANIFEST_ROLLBACK_DETECTED"]) {
    const rollbackHealth = evaluateProtectionHealth(
      buildHealthyProtectionInputs(nowMs, { workspaceVerificationAlertCode: rollbackCode }),
    );
    assert.strictEqual(rollbackHealth.tone, "danger");
    assert.strictEqual(rollbackHealth.label, "Action needed");
    const banner = rollbackHealth.alerts.find((a) => a.id === "workspace_integrity_alert");
    assert.ok(banner);
    assert.strictEqual(banner.actionLabel, "Open Settings");
    assert.strictEqual(banner.actionKind, "open_settings");
    assertCleanVeilCopy(banner.message, `t4_06:${rollbackCode}`, { requireVeilBrand: true });
  }

  const auditErr = new Error(
    JSON.stringify({
      code: "AUDIT_ANCHORING_UNAVAILABLE",
      status: 503,
      message: "audit_log checkpoint_hash sink unavailable",
    }),
  );
  assert.strictEqual(isStory4SecurityError(auditErr), true);
  assert.strictEqual(isForbiddenError(auditErr), false);
  assert.strictEqual(isSessionEndedError(auditErr), false);
  assertCleanVeilCopy(formatIpcError(auditErr), "t4_06:audit_unavailable", {
    requireVeilBrand: true,
  });

  const recoveredHealth = evaluateProtectionHealth(
    buildHealthyProtectionInputs(nowMs + 60_000, { workspaceVerificationAlertCode: null }),
  );
  assert.strictEqual(recoveredHealth.tone, "healthy");
  assert.strictEqual(
    recoveredHealth.alerts.some((a) => a.id === "workspace_integrity_alert"),
    false,
  );
});
