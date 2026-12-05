/**
 * Offline PDF Standard-14 Font Data Loader (#40, #41).
 *
 * Security & CSP Architecture:
 * - Zero `fetch()`, zero `XMLHttpRequest`, zero `blob:` URLs, zero `<style>` injection,
 *   zero external network URLs (`default-src 'none'; connect-src 'self'; style-src 'self'`).
 * - Strictly allowlists the 14 bundled `pdfjs-dist/standard_fonts/` font assets to
 *   prevent path traversal or arbitrary file reads.
 * - In Vite builds/dev (`vite.config.ts`), this module is transformed at build time into
 *   an inline base64-encoded map of the exact 14 font assets from `pdfjs-dist/standard_fonts/`,
 *   decoded strictly in RAM via `atob()` into a fresh `Uint8Array` on every request.
 * - In Node 22 headless test runs (`node --test`), loads the exact same allowlisted files
 *   directly from local `node_modules/pdfjs-dist/standard_fonts/` using Node's builtin loader.
 */

export const STANDARD_FONT_ALLOWLIST: ReadonlySet<string> = new Set([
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
]);

interface NodeProcessLike {
  versions?: { node?: string };
  getBuiltinModule?: (id: string) => unknown;
}

/**
 * Loads one of the 14 allowlisted PDF.js Standard-14 font files completely offline,
 * returning a freshly allocated `Uint8Array` (never mutating or aliasing shared storage).
 */
export async function loadOfflineStandardFontBytes(
  filename: string,
): Promise<Uint8Array> {
  if (!STANDARD_FONT_ALLOWLIST.has(filename)) {
    throw new Error(`Unsupported PDF standard font asset requested: ${filename}`);
  }

  const nodeProc = (globalThis as { process?: NodeProcessLike }).process;
  if (
    nodeProc?.versions?.node &&
    typeof nodeProc.getBuiltinModule === "function"
  ) {
    const fs = nodeProc.getBuiltinModule("node:fs") as {
      readFileSync: (p: string) => Uint8Array;
    };
    const path = nodeProc.getBuiltinModule("node:path") as {
      dirname: (p: string) => string;
      resolve: (...parts: string[]) => string;
    };
    const url = nodeProc.getBuiltinModule("node:url") as {
      fileURLToPath: (u: string) => string;
    };

    const currentDir = path.dirname(url.fileURLToPath(import.meta.url));
    const fontPath = path.resolve(
      currentDir,
      "..",
      "node_modules",
      "pdfjs-dist",
      "standard_fonts",
      filename,
    );
    const bytes = fs.readFileSync(fontPath);
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    return copy;
  }

  throw new Error(
    `Offline standard font bundle not initialized for asset: ${filename}`,
  );
}
