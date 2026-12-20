import test from "node:test";
import assert from "node:assert/strict";

import {
  AUDIT_ANCHORING_UNAVAILABLE_ERROR_MESSAGE,
  BLOB_ROLLBACK_DETECTED_ERROR_MESSAGE,
  COMMITMENT_CONFLICT_ERROR_MESSAGE,
  MANIFEST_ROLLBACK_DETECTED_ERROR_MESSAGE,
  STORY3_SECURITY_ERROR_MESSAGES,
  STORY4_SECURITY_ERROR_MESSAGES,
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
} from "../src/ipc.ts";
import { buildVerificationIntegrityAlert } from "../src/workspaceHubModel.ts";
import { formatFriendlyKeyRefreshError } from "../src/workspaceKeyRefreshModal.ts";
import { formatFriendlyDeviceError } from "../src/devicesSettingsPanel.ts";
import { formatFriendlyShareError } from "../src/shareModal.ts";
import { formatFriendlyMoveError } from "../src/moveModal.ts";

const FORBIDDEN_CRYPTO_OR_PATH_JARGON =
  /\b(AES-GCM|AEAD|HKDF|WKEK|DEK|X25519|ML-KEM|FIPS 203|KEM|Ed25519|RSK_u|RPK_u|DSK_d|DPK_d|opaque blob|ciphertext|DPoP|manifest|roster|commitment|epoch|envelope|keystore|sha256|blob_id|audit_log|checkpoint_hash|prev_blob_sha256|LibreOfficeKit|LOK|IfMatch|Veil Office Suite)\b|\/home\/|\/Users\/|\/tmp\/|\/var\/|C:\\Users\\|\.vblob|\.root\.keystore\.json|identity_pins\.json/i;

const ALL_STORY4_CODES = [
  "BLOB_ROLLBACK_DETECTED",
  "MANIFEST_ROLLBACK_DETECTED",
  "COMMITMENT_CONFLICT",
  "AUDIT_ANCHORING_UNAVAILABLE",
];

test("Story 3 security message map remains strictly 10 keys without regression", () => {
  assert.equal(Object.keys(STORY3_SECURITY_ERROR_MESSAGES).length, 10);
  for (const code of ALL_STORY4_CODES) {
    assert.equal(
      Object.prototype.hasOwnProperty.call(STORY3_SECURITY_ERROR_MESSAGES, code),
      false,
      `Story 4 code ${code} must not pollute STORY3_SECURITY_ERROR_MESSAGES`,
    );
    assert.equal(
      isStory3SecurityError({ code, message: "internal detail" }),
      false,
    );
  }
});

test("All 4 Story 4 canonical error codes map to plain-language, jargon-free Veil copy across all formatters", () => {
  assert.deepEqual(
    Object.keys(STORY4_SECURITY_ERROR_MESSAGES).sort(),
    [...ALL_STORY4_CODES].sort(),
  );

  const expectedByCode = {
    BLOB_ROLLBACK_DETECTED: BLOB_ROLLBACK_DETECTED_ERROR_MESSAGE,
    MANIFEST_ROLLBACK_DETECTED: MANIFEST_ROLLBACK_DETECTED_ERROR_MESSAGE,
    COMMITMENT_CONFLICT: COMMITMENT_CONFLICT_ERROR_MESSAGE,
    AUDIT_ANCHORING_UNAVAILABLE: AUDIT_ANCHORING_UNAVAILABLE_ERROR_MESSAGE,
  };

  for (const code of ALL_STORY4_CODES) {
    const err = {
      code,
      status: code === "COMMITMENT_CONFLICT" ? 409 : code === "AUDIT_ANCHORING_UNAVAILABLE" ? 503 : undefined,
      message: "raw server internal blob_id=abc sha256=deadbeef /home/alice/.vblob",
    };
    const expected = expectedByCode[code];

    assert.equal(isStory4SecurityError(err), true);
    assert.equal(formatStory4SecurityError(err), expected);
    assert.equal(formatIpcError(err), expected);
    assert.equal(formatFriendlyAuthError(err, "login"), expected);
    assert.equal(formatFriendlyAuthError(err, "refresh"), expected);
    assert.equal(formatFriendlyKeyRefreshError(err), expected);
    assert.equal(formatFriendlyDeviceError(err, "list"), expected);
    assert.equal(formatFriendlyDeviceError(err, "revoke"), expected);
    assert.equal(formatFriendlyDeviceError(err, "approve"), expected);
    assert.equal(formatFriendlyShareError(err, "share"), expected);
    assert.equal(formatFriendlyMoveError(err, "file"), expected);
    assert.equal(formatFriendlyMoveError(err, "folder"), expected);

    assert.equal(
      FORBIDDEN_CRYPTO_OR_PATH_JARGON.test(expected),
      false,
      `Story 4 copy for ${code} must not contain crypto/internal jargon or filesystem paths: ${expected}`,
    );
    assert.equal(
      expected.includes("deadbeef") || expected.includes("/home/alice"),
      false,
      `Story 4 copy for ${code} must never leak raw error payload`,
    );
  }

  for (const fallbackCode of ["BLOB_COMMITMENT_REQUIRED", "BLOB_COMMITMENT_INVALID"]) {
    const err = {
      code: fallbackCode,
      status: fallbackCode === "BLOB_COMMITMENT_REQUIRED" ? 409 : 400,
      message: "raw blob_id sha256 manifest commitment",
    };
    const formatted = formatIpcError(err);
    assert.equal(
      FORBIDDEN_CRYPTO_OR_PATH_JARGON.test(formatted),
      false,
      `Defensive fallback for ${fallbackCode} must remain jargon-free: ${formatted}`,
    );
    assert.ok(formatted.includes("Veil"));
    const keyRefreshFormatted = formatFriendlyKeyRefreshError(err);
    assert.equal(
      keyRefreshFormatted,
      formatted,
      `formatFriendlyKeyRefreshError must handle ${fallbackCode} explicitly before generic 409/fallback`,
    );
  }
});

test("Story 4 errors are never misclassified as session-ended, forbidden, or draft-revoked", () => {
  for (const code of ALL_STORY4_CODES) {
    for (const status of [undefined, 401, 403, 409, 503]) {
      const err = { code, status, message: "verification failure" };
      assert.equal(isSessionEndedError(err), false, `${code} (${status}) must not trigger session teardown`);
      assert.equal(isSessionRefreshAuthError(err), false, `${code} (${status}) must not trigger refresh auth logout`);
      assert.equal(isForbiddenError(err), false, `${code} (${status}) must not be masked as generic permission denied`);
      assert.equal(isDraftAccessRevokedError(err), false, `${code} (${status}) must not be misclassified as draft revocation`);
    }
  }
});

test("Workspace integrity alert banner & conflict predicates classify Story 4 codes accurately", () => {
  for (const rollbackCode of ["BLOB_ROLLBACK_DETECTED", "MANIFEST_ROLLBACK_DETECTED"]) {
    const err = { code: rollbackCode, message: "rollback detected" };
    assert.equal(isWorkspaceIntegrityError(err), true);
    assert.equal(isStorageConflictError(err), false);

    const banner = buildVerificationIntegrityAlert(rollbackCode);
    assert.ok(banner, `expected workspace integrity banner for ${rollbackCode}`);
    assert.equal(banner.id, "workspace_integrity_alert");
    assert.equal(banner.severity, "error");
    assert.equal(banner.actionKind, "open_settings");
    assert.equal(banner.actionLabel, "Open Settings");
    assert.equal(
      FORBIDDEN_CRYPTO_OR_PATH_JARGON.test(banner.message),
      false,
      `banner message for ${rollbackCode} must stay jargon-free`,
    );
  }

  const conflictErr = {
    code: "COMMITMENT_CONFLICT",
    status: 409,
    message: "expected revision mismatch",
  };
  assert.equal(isStorageConflictError(conflictErr), true);
  assert.equal(isStorageConflictError({ code: "storage_conflict", message: "conflict" }), true);
  assert.equal(isWorkspaceIntegrityError(conflictErr), false);
  assert.equal(buildVerificationIntegrityAlert("COMMITMENT_CONFLICT"), null);

  const conflictFormatted = formatIpcError(conflictErr);
  assert.equal(conflictFormatted, COMMITMENT_CONFLICT_ERROR_MESSAGE);
  assert.equal(FORBIDDEN_CRYPTO_OR_PATH_JARGON.test(conflictFormatted), false);

  const auditErr = {
    code: "AUDIT_ANCHORING_UNAVAILABLE",
    status: 503,
    message: "audit checkpoint anchoring failed",
  };
  assert.equal(isStorageConflictError(auditErr), false);
  assert.equal(isWorkspaceIntegrityError(auditErr), false);
  assert.equal(buildVerificationIntegrityAlert("AUDIT_ANCHORING_UNAVAILABLE"), null);
});
