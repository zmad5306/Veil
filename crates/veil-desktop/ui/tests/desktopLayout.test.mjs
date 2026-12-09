import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_SRC_DIR = path.resolve(__dirname, "../src");

test("styles.css keeps .field flex-basis scoped to horizontal .form-inline rows so vertical .form-stack inputs do not bloat", () => {
  const css = fs.readFileSync(path.join(UI_SRC_DIR, "styles.css"), "utf8");

  const fieldRuleMatch = css.match(/(?:^|\n)\.field\s*\{([^}]*)\}/);
  assert.ok(fieldRuleMatch, "expected base .field rule in styles.css");
  assert.doesNotMatch(
    fieldRuleMatch[1],
    /\bflex(?:-basis)?\s*:/,
    "base .field rule must not set flex/flex-basis (which becomes height inside vertical .form-stack/.form-grid)",
  );

  assert.match(
    css,
    /\.form-inline\s+\.field\s*\{[^}]*flex:\s*1\s+1\s+200px\s*;/,
    "horizontal .form-inline rows must retain flex: 1 1 200px on .field",
  );
});

test("styles.css defines light-first :root tokens and [data-theme=\"dark\"] overrides", () => {
  const css = fs.readFileSync(path.join(UI_SRC_DIR, "styles.css"), "utf8");

  assert.match(css, /:root\s*\{[\s\S]*?color-scheme:\s*light\s*;/);
  assert.match(css, /:root\s*\{[\s\S]*?--bg:\s*#ffffff\s*;/i);
  assert.match(css, /:root\s*\{[\s\S]*?--bg-rail:\s*#f5f7fa\s*;/i);
  assert.match(css, /\[data-theme="dark"\]\s*\{[\s\S]*?color-scheme:\s*dark\s*;/);
  assert.match(css, /\.hub-shell\s*\{/);
  assert.match(css, /\.hub-sidebar\s*\{/);
  assert.match(css, /\.hub-main\s*\{/);
  assert.match(css, /\.hub-modal\s*\{/);
});

test("workspaceBrowser.css defines OneDrive-style command bar, file table/grid, context menu, and collapsible details drawer", () => {
  const css = fs.readFileSync(
    path.join(UI_SRC_DIR, "workspaceBrowser.css"),
    "utf8",
  );

  assert.match(css, /\.hub-command-bar\s*\{/);
  assert.match(css, /\.hub-file-table\s*\{/);
  assert.match(css, /\.hub-file-grid\s*\{/);
  assert.match(css, /\.hub-context-menu\s*\{/);
  assert.match(css, /\.hub-details-drawer\s*\{/);
  assert.match(css, /\.hub-details-host\.hub-details-collapsed\s*\{[^}]*display:\s*none\s*;/);
});

test("main.ts uses Workspace Hub shell and moves security diagnostics into tabbed Security & Settings modal", () => {
  const mainSource = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");

  assert.match(mainSource, /import "\.\/workspaceBrowser\.css";/);
  assert.match(mainSource, /shell\.id\s*=\s*"veil-app-shell"/);
  assert.match(mainSource, /protectedBtn\.id\s*=\s*"veil-protected-pill"/);
  assert.match(mainSource, /dialog\.id\s*=\s*"veil-settings-modal"/);
  assert.match(mainSource, /modalHost\.id\s*=\s*"veil-modal-host"/);
  assert.match(mainSource, /toastHost\.id\s*=\s*"veil-toast-host"/);

  assert.doesNotMatch(
    mainSource,
    /function renderStatusCard\(/,
    "main.ts must not render the legacy diagnostic status card on the main workspace canvas",
  );
  assert.doesNotMatch(
    mainSource,
    /Zero-Knowledge Workspace/,
    "main.ts must not display the removed Zero-Knowledge Workspace subtitle",
  );
});

test("tauri.conf.json main window title matches Veil branding", () => {
  const tauriConf = JSON.parse(
    fs.readFileSync(path.resolve(UI_SRC_DIR, "../../tauri.conf.json"), "utf8"),
  );
  assert.equal(tauriConf.app.windows[0].title, "Veil");
});
