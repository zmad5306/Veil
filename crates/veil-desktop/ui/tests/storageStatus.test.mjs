import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { formatStorageStatusSummary } from "../src/desktopSecurityGuards.ts";
import { formatIpcError } from "../src/ipc.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_SRC_DIR = path.resolve(__dirname, "../src");

const FORBIDDEN_JARGON =
  /webdav|\bipc\b|\brust\b|sync_root|nextcloud-local|app_password|bearer_token|veil_nextcloud|veil_sync|\bbearer\b|\betag\b|propfind|fail-closed/i;

test("formatStorageStatusSummary formats all five storage backends for connected and unconfigured states without jargon", () => {
  const cases = [
    ["nextcloud", "Nextcloud"],
    ["nextcloud-local", "Nextcloud (Local Folder)"],
    ["s3", "Amazon S3"],
    ["onedrive", "OneDrive"],
    ["gdrive", "Google Drive"],
    ["unknown-provider", "Cloud Storage"],
    [undefined, "Cloud Storage"],
  ];

  for (const [backend, expectedLabel] of cases) {
    const connected = formatStorageStatusSummary({
      storage_backend: backend,
      storage_configured: true,
      sync_root_configured: backend === "nextcloud-local",
    });
    assert.equal(connected, `${expectedLabel} — Connected`);
    assert.doesNotMatch(
      connected,
      FORBIDDEN_JARGON,
      `connected summary for ${String(backend)} must remain jargon-free`,
    );

    const unconfigured = formatStorageStatusSummary({
      storage_backend: backend,
      storage_configured: false,
      sync_root_configured: false,
    });
    assert.equal(unconfigured, `${expectedLabel} — Not configured`);
    assert.doesNotMatch(
      unconfigured,
      FORBIDDEN_JARGON,
      `unconfigured summary for ${String(backend)} must remain jargon-free`,
    );
  }
});

test("formatStorageStatusSummary handles null status and backwards-compatible payloads omitting storage_configured", () => {
  const pending = formatStorageStatusSummary(null);
  assert.equal(pending, "Checking…");
  assert.doesNotMatch(pending, FORBIDDEN_JARGON);

  assert.equal(
    formatStorageStatusSummary({
      storage_backend: "nextcloud-local",
      sync_root_configured: true,
    }),
    "Nextcloud (Local Folder) — Connected",
  );
  assert.equal(
    formatStorageStatusSummary({
      storage_backend: "nextcloud",
      sync_root_configured: false,
    }),
    "Nextcloud — Not configured",
  );
  assert.equal(
    formatStorageStatusSummary({
      storage_backend: "nextcloud",
      storage_configured: true,
      sync_root_configured: false,
    }),
    "Nextcloud — Connected",
  );
});

test("formatIpcError maps config_error and storage_error to plain-language jargon-free copy", () => {
  const configBanner = formatIpcError({
    code: "config_error",
    message:
      "Nextcloud WebDAV requires VEIL_NEXTCLOUD_APP_PASSWORD or VEIL_STORAGE_BACKEND=nextcloud-local with VEIL_SYNC_ROOT",
  });
  assert.doesNotMatch(configBanner, FORBIDDEN_JARGON);
  assert.match(configBanner, /storage/i);

  const storageBanner = formatIpcError({
    code: "storage_error",
    message: "Nextcloud WebDAV PROPFIND failed with invalid ETag from sync_root",
  });
  assert.doesNotMatch(storageBanner, FORBIDDEN_JARGON);
  assert.match(storageBanner, /storage/i);
});

test("main.ts wires formatStorageStatusSummary into renderStatusCard without innerHTML or legacy Storage Sync label", () => {
  const mainSource = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
  assert.match(mainSource, /formatStorageStatusSummary\(state\.status\)/);
  assert.match(mainSource, /\["Storage",\s*formatStorageStatusSummary\(state\.status\)\]/);
  assert.doesNotMatch(mainSource, /"Storage Sync"/);
  assert.doesNotMatch(mainSource, /\binnerHTML\b/);
});
