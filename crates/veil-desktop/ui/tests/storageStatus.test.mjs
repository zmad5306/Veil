import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { formatStorageStatusSummary } from "../src/desktopSecurityGuards.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_SRC_DIR = path.resolve(__dirname, "../src");

const FORBIDDEN_JARGON =
  /webdav|\bipc\b|\brust\b|sync_root|nextcloud-local|app_password|\bbearer\b|\betag\b|propfind|fail-closed/i;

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

test("main.ts wires formatStorageStatusSummary into renderStatusCard without innerHTML or legacy Storage Sync label", () => {
  const mainSource = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
  assert.match(mainSource, /formatStorageStatusSummary\(state\.status\)/);
  assert.match(mainSource, /\["Storage",\s*formatStorageStatusSummary\(state\.status\)\]/);
  assert.doesNotMatch(mainSource, /"Storage Sync"/);
});
