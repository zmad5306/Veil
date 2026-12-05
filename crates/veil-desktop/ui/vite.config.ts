import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, type Plugin } from "vite";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STANDARD_FONTS_DATA_PATH = path
  .resolve(__dirname, "src", "pdfStandardFontsData.ts")
  .replace(/\\/g, "/");
const PDFJS_STANDARD_FONTS_DIR = path.resolve(
  __dirname,
  "node_modules",
  "pdfjs-dist",
  "standard_fonts",
);

const STANDARD_FONT_FILENAMES = [
  "FoxitDingbats.pfb",
  "FoxitFixed.pfb",
  "FoxitFixedBold.pfb",
  "FoxitFixedBoldItalic.pfb",
  "FoxitFixedItalic.pfb",
  "FoxitSerif.pfb",
  "FoxitSerifBold.pfb",
  "FoxitSerifBoldItalic.pfb",
  "FoxitSerifItalic.pfb",
  "FoxitSymbol.pfb",
  "LiberationSans-Bold.ttf",
  "LiberationSans-BoldItalic.ttf",
  "LiberationSans-Italic.ttf",
  "LiberationSans-Regular.ttf",
] as const;

/**
 * Inlines the 14 pinned `pdfjs-dist/standard_fonts/` binaries directly into the
 * browser bundle at build/dev time so PDF.js Standard-14 fonts render 100% offline
 * with ZERO `fetch()`, ZERO `XMLHttpRequest`, ZERO `blob:` URLs, and ZERO `<style>`
 * injection under Veil's strict CSP.
 */
function veilOfflineStandardFontsPlugin(): Plugin {
  return {
    name: "veil-offline-standard-fonts",
    enforce: "pre",
    load(id) {
      const normalized = id.split("?")[0]?.replace(/\\/g, "/") ?? "";
      if (normalized !== STANDARD_FONTS_DATA_PATH) {
        return null;
      }

      const entries: Record<string, string> = {};
      for (const name of STANDARD_FONT_FILENAMES) {
        const fontBytes = fs.readFileSync(
          path.join(PDFJS_STANDARD_FONTS_DIR, name),
        );
        entries[name] = fontBytes.toString("base64");
      }

      return [
        `const BUNDLED_STANDARD_FONTS_B64 = ${JSON.stringify(entries)};`,
        `export const STANDARD_FONT_ALLOWLIST = new Set(Object.keys(BUNDLED_STANDARD_FONTS_B64));`,
        `export async function loadOfflineStandardFontBytes(filename) {`,
        `  if (!Object.prototype.hasOwnProperty.call(BUNDLED_STANDARD_FONTS_B64, filename)) {`,
        `    throw new Error("Unsupported PDF standard font asset requested: " + filename);`,
        `  }`,
        `  const binary = atob(BUNDLED_STANDARD_FONTS_B64[filename]);`,
        `  const out = new Uint8Array(binary.length);`,
        `  for (let i = 0; i < binary.length; i += 1) {`,
        `    out[i] = binary.charCodeAt(i);`,
        `  }`,
        `  return out;`,
        `}`,
      ].join("\n");
    },
  };
}

export default defineConfig({
  plugins: [veilOfflineStandardFontsPlugin()],
  clearScreen: false,
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: ["es2022", "chrome105", "safari15"],
    sourcemap: false,
    cssCodeSplit: false,
  },
});
