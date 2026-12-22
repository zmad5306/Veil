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

test("watermarkOverlay.css and markdownWiki.css prevent programmatic scroll-container shift on the watermark host during live Wiki editing", () => {
  const watermarkCss = fs.readFileSync(
    path.join(UI_SRC_DIR, "watermarkOverlay.css"),
    "utf8",
  );
  const wikiCss = fs.readFileSync(
    path.join(UI_SRC_DIR, "markdownWiki.css"),
    "utf8",
  );

  // `overflow: clip` prevents browsers from programmatically scrolling the
  // watermark host when a child textarea receives focus, avoiding false-positive
  // watermark geometry tamper lockouts.
  assert.match(
    watermarkCss,
    /\.veil-watermark-host\s*\{[^}]*overflow:\s*clip\s*;/,
    ".veil-watermark-host must declare overflow: clip so focusing descendants cannot shift scrollTop",
  );
  assert.match(
    wikiCss,
    /\.wiki-surface-frame\s*\{[^}]*overflow:\s*clip\s*;/,
    ".wiki-surface-frame must declare overflow: clip",
  );
  assert.match(
    wikiCss,
    /\.wiki-surface-content\s*\{[^}]*min-height:\s*0\s*;[^}]*overflow:\s*hidden\s*;/,
    ".wiki-surface-content must constrain flex height internally",
  );
  assert.match(
    wikiCss,
    /\.wiki-body-grid\s*\{[^}]*min-height:\s*0\s*;[^}]*overflow:\s*hidden\s*;/,
    ".wiki-body-grid must constrain flex height internally",
  );
  assert.match(
    wikiCss,
    /\.wiki-editor-textarea\s*\{[^}]*overflow-y:\s*auto\s*;/,
    ".wiki-editor-textarea must own vertical scrolling inside the constrained wiki pane",
  );
});

test("workspaceBrowser.css constrains .hub-file-table with table-layout: fixed so wide rows never overlap .hub-details-host", () => {
  const css = fs.readFileSync(
    path.join(UI_SRC_DIR, "workspaceBrowser.css"),
    "utf8",
  );

  assert.match(
    css,
    /\.hub-file-table\s*\{[^}]*table-layout:\s*fixed\s*;/,
    ".hub-file-table must use table-layout: fixed to keep columns inside .hub-files-pane",
  );
  assert.match(
    css,
    /\.hub-cell-name\s*\{[^}]*overflow:\s*hidden\s*;/,
    ".hub-cell-name must clip overflow so long filenames and edit-lease pills cannot spill across columns",
  );
  assert.match(
    css,
    /\.hub-details-host\s*\{[^}]*z-index:\s*2\s*;/,
    ".hub-details-host must establish a clean stacking context above .hub-files-pane",
  );
});

test("styles.css styles both .hub-modal-header and .hub-modal-head with header padding and divider border", () => {
  const css = fs.readFileSync(path.join(UI_SRC_DIR, "styles.css"), "utf8");

  assert.match(
    css,
    /\.hub-modal-header\s*,\s*\.hub-modal-head\s*\{[^}]*padding:\s*16px\s+20px\s*;[^}]*border-bottom:\s*1px\s+solid\s+var\(--border\)\s*;/,
    "styles.css must style .hub-modal-head alongside .hub-modal-header so Edit Lease, Conflict, Draft, and Tab modals have consistent header padding",
  );
});

test("devicesSettingsPanel.css delegates scrolling to .hub-modal-body without nested inner scrollbars on .devices-list", () => {
  const css = fs.readFileSync(
    path.join(UI_SRC_DIR, "devicesSettingsPanel.css"),
    "utf8",
  );
  const blockMatch = css.match(/\.devices-list\s*\{([^}]*)\}/);
  assert.ok(blockMatch, ".devices-list rule must exist in devicesSettingsPanel.css");
  assert.doesNotMatch(
    blockMatch[1],
    /max-height\s*:/,
    ".devices-list must not cap max-height inside .hub-modal-body (causes double scrollbars and clipped device cards when inline SAS pairing expands on Windows)",
  );
  assert.doesNotMatch(
    blockMatch[1],
    /overflow-y\s*:\s*auto/,
    ".devices-list must not declare an inner overflow-y: auto scroll container",
  );
});

test("shareModal.css pads .share-modal-footer with a top divider because footer sits directly under .hub-modal", () => {
  const css = fs.readFileSync(path.join(UI_SRC_DIR, "shareModal.css"), "utf8");
  const blockMatch = css.match(/\.share-modal-footer\s*\{([^}]*)\}/);
  assert.ok(blockMatch, ".share-modal-footer rule must exist in shareModal.css");
  assert.match(
    blockMatch[1],
    /padding:\s*12px\s+20px\s+16px\s*;/,
    ".share-modal-footer must declare explicit padding so the Close button does not sit flush against the modal edge",
  );
  assert.match(
    blockMatch[1],
    /border-top:\s*1px\s+solid\s+var\(--border\)\s*;/,
    ".share-modal-footer must include a subtle divider border above the footer actions",
  );
});

test("tabWorkspace.css keeps Split View pane headers responsive so filenames and status badges never clip behind search", () => {
  const css = fs.readFileSync(path.join(UI_SRC_DIR, "tabWorkspace.css"), "utf8");

  assert.match(
    css,
    /\.doc-tab-header-left\s*\{[^}]*overflow:\s*hidden\s*;/,
    ".doc-tab-header-left must clip overflow so title text truncates cleanly",
  );
  assert.match(
    css,
    /\.doc-split-container\.doc-split-active\s+\.doc-tab-header-left\s*\{[^}]*flex:\s*1\s+1\s+140px\s*;/,
    "Split View pane headers must reserve flex-basis space for the document title and status badge",
  );
  assert.match(
    css,
    /\.doc-split-container\.doc-split-active\s+\.doc-tab-header-center\s*\{[^}]*flex:\s*0\s+1\s+130px\s*;/,
    "Split View pane headers must compact the in-document search bar so the Saved/View-only badge is never clipped",
  );
});
