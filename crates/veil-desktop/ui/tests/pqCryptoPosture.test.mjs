import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  describeCryptoPosture,
  formatCryptoPostureSummary,
} from "../src/desktopSecurityGuards.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_SRC_DIR = path.resolve(__dirname, "../src");
const DESKTOP_ROOT = path.resolve(__dirname, "..", "..");

test("describeCryptoPosture & formatCryptoPostureSummary surface PQ Hybrid (X25519 + ML-KEM-768)", () => {
  const display = describeCryptoPosture(
    {
      status: "authenticated",
      active_device_id: "dev_pq_laptop",
      crypto_posture: "pq_hybrid_x25519_mlkem768",
      device_key_algorithm: "x25519-mlkem768",
    },
    {
      key_wrap_algorithms: [
        "x25519-mlkem768-hkdf-sha256-aes-256-gcm",
        "x25519-mlkem768-hkdf-sha256-chacha20-poly1305",
        "x25519-hkdf-sha256-aes-256-gcm",
        "x25519-hkdf-sha256-chacha20-poly1305",
      ],
    },
  );

  assert.equal(display.tone, "pq-hybrid");
  assert.equal(display.badgeLabel, "PQ Hybrid (X25519 + ML-KEM-768)");
  assert.match(display.detail, /dev_pq_laptop/);
  assert.match(display.detail, /FIPS 203/);
  assert.equal(
    formatCryptoPostureSummary(
      {
        status: "authenticated",
        active_device_id: "dev_pq_laptop",
        crypto_posture: "pq_hybrid_x25519_mlkem768",
        device_key_algorithm: "x25519-mlkem768",
      },
      null,
    ),
    "PQ Hybrid (X25519 + ML-KEM-768) · dev_pq_laptop",
  );
});

test("describeCryptoPosture & formatCryptoPostureSummary surface legacy Classical (X25519) honestly", () => {
  const display = describeCryptoPosture(
    {
      status: "authenticated",
      active_device_id: "dev_legacy_v1",
      crypto_posture: "classical_x25519",
      device_key_algorithm: "x25519",
    },
    null,
  );

  assert.equal(display.tone, "classical");
  assert.equal(display.badgeLabel, "Classical (X25519)");
  assert.match(display.detail, /dev_legacy_v1/);
  assert.match(display.summary, /^Classical \(X25519\)/);
  assert.equal(
    formatCryptoPostureSummary(
      {
        status: "authenticated",
        active_device_id: "dev_legacy_v1",
        crypto_posture: "classical_x25519",
        device_key_algorithm: "x25519",
      },
      null,
    ),
    "Classical (X25519) · dev_legacy_v1 · legacy compatibility",
  );
});

test("describeCryptoPosture handles unauthenticated and pending active device states honestly", () => {
  const unauthPqReady = describeCryptoPosture(
    {
      status: "unauthenticated",
    },
    {
      key_wrap_algorithms: ["x25519-mlkem768-hkdf-sha256-aes-256-gcm"],
    },
  );
  assert.equal(unauthPqReady.tone, "pending");
  assert.equal(unauthPqReady.badgeLabel, "PQ Hybrid Ready");
  assert.match(unauthPqReady.summary, /X25519 \+ ML-KEM-768/);

  const authPendingDevice = describeCryptoPosture(
    {
      status: "authenticated",
    },
    {
      key_wrap_algorithms: ["x25519-mlkem768-hkdf-sha256-aes-256-gcm"],
    },
  );
  assert.equal(authPendingDevice.tone, "pending");
  assert.match(authPendingDevice.detail, /Pending active device/);

  const unknownFallback = describeCryptoPosture(null, null);
  assert.equal(unknownFallback.tone, "pending");
  assert.equal(unknownFallback.summary, "Pending active device");
});

test("main.ts wires Cryptographic Posture status card strictly via el() with zero innerHTML or inline styles", () => {
  const mainSource = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
  assert.match(mainSource, /describeCryptoPosture\(/);
  assert.match(mainSource, /Cryptographic Posture/);
  assert.match(mainSource, /crypto-posture-badge/);

  const tsFiles = fs
    .readdirSync(UI_SRC_DIR)
    .filter((f) => f.endsWith(".ts"))
    .sort();
  assert.ok(tsFiles.length > 0);

  for (const filename of tsFiles) {
    const raw = fs.readFileSync(path.join(UI_SRC_DIR, filename), "utf8");
    const codeOnly = raw
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/[^\n]*/g, "");
    assert.doesNotMatch(
      codeOnly,
      /\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b/,
      `${filename} must not use unsafe HTML injection APIs`,
    );
    assert.doesNotMatch(
      codeOnly,
      /\.style\.|setAttribute\(\s*["']style["']|createElement\(\s*["']style["']/,
      `${filename} must not use inline styles or dynamic <style> tags`,
    );
  }
});

test("tauri.conf.json CSP and desktop-core.json capabilities remain strictly frozen", () => {
  const tauriConf = JSON.parse(
    fs.readFileSync(path.join(DESKTOP_ROOT, "tauri.conf.json"), "utf8"),
  );
  const csp = tauriConf.app.security.csp;
  assert.equal(
    csp,
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; worker-src 'none'",
  );
  assert.equal(tauriConf.app.security.freezePrototype, true);
  assert.equal(tauriConf.app.withGlobalTauri, false);

  const capabilities = JSON.parse(
    fs.readFileSync(
      path.join(DESKTOP_ROOT, "capabilities", "desktop-core.json"),
      "utf8",
    ),
  );
  assert.deepEqual(capabilities.permissions, [
    "core:event:allow-listen",
    "core:event:allow-unlisten",
  ]);
});
