import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_SRC_DIR = path.resolve(__dirname, "../src");

test("styles.css keeps .field flex-basis scoped to horizontal flex rows so vertical .form-stack inputs do not bloat", () => {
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
    /\.form-inline\s+\.field[\s\S]*?\.wb-switcher-bar\s+\.field\s*\{[^}]*flex:\s*1\s+1\s+200px\s*;/,
    "horizontal .form-inline and .wb-switcher-bar rows must retain flex: 1 1 200px on .field",
  );
  assert.match(
    css,
    /\.card-full\s*\{[^}]*grid-column:\s*1\s*\/\s*-1\s*;/,
    "styles.css must define .card-full with grid-column: 1 / -1",
  );
});

test("Open Documents card uses full-width .card-full layout in main.ts", () => {
  const mainSource = fs.readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8");
  assert.match(
    mainSource,
    /el\("section",\s*"card card-full"\);\s*\n\s*card\.id\s*=\s*"veil-active-documents-panel"/,
    "Open Documents card must span full grid width via .card-full",
  );
});
