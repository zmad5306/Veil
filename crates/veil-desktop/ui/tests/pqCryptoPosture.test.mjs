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

test("describeCryptoPosture & formatCryptoPostureSummary surface Post-Quantum Protected cleanly", () => {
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
  assert.equal(display.badgeLabel, "Post-Quantum Protected");
  assert.equal(display.detail, "Hybrid quantum-resistant encryption active");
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
    "Post-Quantum Protected — Hybrid quantum-resistant encryption active",
  );
  // Zero jargon or raw device_id leakage in user-facing copy.
  for (const text of [display.badgeLabel, display.detail, display.summary]) {
    assert.doesNotMatch(text, /dev_pq_laptop|FIPS 203|KEM|keystore|\bv1\b|\bv2\b/i);
  }
});

test("describeCryptoPosture & formatCryptoPostureSummary surface legacy Standard Encryption cleanly", () => {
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
  assert.equal(display.badgeLabel, "Standard Encryption");
  assert.equal(
    display.detail,
    "Legacy device key — re-enroll this device via CLI for post-quantum protection",
  );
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
    "Standard Encryption — Legacy device key — re-enroll this device via CLI for post-quantum protection",
  );
  for (const text of [display.badgeLabel, display.detail, display.summary]) {
    assert.doesNotMatch(text, /dev_legacy_v1|FIPS 203|KEM|keystore|\bv1\b|\bv2\b/i);
  }
});

test("describeCryptoPosture handles unauthenticated and pending active device states cleanly", () => {
  const unauthReady = describeCryptoPosture(
    {
      status: "unauthenticated",
    },
    {
      key_wrap_algorithms: ["x25519-mlkem768-hkdf-sha256-aes-256-gcm"],
    },
  );
  assert.equal(unauthReady.tone, "pending");
  assert.equal(unauthReady.badgeLabel, "Ready");
  assert.equal(unauthReady.detail, "Sign in to verify device protection");
  assert.equal(unauthReady.summary, "Ready — Sign in to verify device protection");

  const authPendingDevice = describeCryptoPosture(
    {
      status: "authenticated",
    },
    {
      key_wrap_algorithms: ["x25519-mlkem768-hkdf-sha256-aes-256-gcm"],
    },
  );
  assert.equal(authPendingDevice.tone, "pending");
  assert.equal(authPendingDevice.badgeLabel, "Ready");
  assert.equal(
    authPendingDevice.detail,
    "Open a workspace to verify active device protection",
  );
  assert.equal(
    authPendingDevice.summary,
    "Ready — Open a workspace to verify active device protection",
  );

  const unknownFallback = describeCryptoPosture(null, null);
  assert.equal(unknownFallback.tone, "pending");
  assert.equal(unknownFallback.badgeLabel, "Ready");
  assert.equal(unknownFallback.detail, "Sign in to verify device protection");
  assert.equal(
    unknownFallback.summary,
    "Ready — Sign in to verify device protection",
  );
});

test("main.ts wires Quantum Protection status card strictly via el() with zero innerHTML or inline styles", () => {
  const mainSource = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
  assert.match(mainSource, /describeCryptoPosture\(/);
  assert.match(mainSource, /Quantum Protection/);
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
