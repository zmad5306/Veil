/**
 * Zero-XSS, zero-dependency Markdown AST parser & pure-DOM renderer (#98).
 *
 * Security & CSP Invariants:
 * - ZERO `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `DOMParser`.
 * - ZERO inline `style="..."`, `.style.*`, or `<style>` tags (`style-src 'self'`).
 * - ZERO `<img>` elements rendered (all external/embedded images render as offline policy badges).
 * - ZERO `<a href>` elements for external or dangerous schemes; allowlist ONLY internal
 *   relative `.md`/`.markdown`, `[[wikilink]]`, and `#heading` anchors rendered as `<button>`.
 * - Raw HTML tags (`<script>`, `<img onerror=...>`, `<svg onload=...>`, `<iframe>`, `<style>`)
 *   are NEVER parsed as HTML and are emitted strictly as literal `text` nodes via `textContent`.
 */

export interface MarkdownFrontmatter {
  title?: string;
  emoji?: string;
  tags: string[];
  rawLineCount: number;
}

export type MarkdownCalloutVariant =
  | "note"
  | "tip"
  | "important"
  | "warning"
  | "caution";

export type MarkdownTableAlign = "left" | "center" | "right" | null;

export type MarkdownLinkKind =
  | "anchor"
  | "internal_md"
  | "blocked_external"
  | "blocked_dangerous";

export interface WikiTocEntry {
  depth: 1 | 2 | 3 | 4 | 5 | 6;
  id: string;
  text: string;
  sourceLine: number;
}

export type MarkdownInlineNode =
  | { type: "text"; value: string }
  | { type: "strong"; children: MarkdownInlineNode[] }
  | { type: "emphasis"; children: MarkdownInlineNode[] }
  | { type: "strikethrough"; children: MarkdownInlineNode[] }
  | { type: "inline_code"; value: string }
  | { type: "line_break" }
  | {
      type: "link";
      rawUrl: string;
      kind: MarkdownLinkKind;
      target: string;
      fragment?: string;
      children: MarkdownInlineNode[];
    }
  | {
      type: "wikilink";
      rawTarget: string;
      targetPath: string;
      fragment?: string;
      label: string;
    }
  | {
      type: "image_blocked";
      alt: string;
      rawUrl: string;
      reason: string;
    };

export interface MarkdownListItem {
  checked: boolean | null;
  sourceLine: number;
  children: MarkdownBlockNode[];
}

export type MarkdownBlockNode =
  | {
      type: "heading";
      depth: 1 | 2 | 3 | 4 | 5 | 6;
      id: string;
      text: string;
      children: MarkdownInlineNode[];
      startLine: number;
    }
  | { type: "paragraph"; children: MarkdownInlineNode[]; startLine: number }
  | {
      type: "code_block";
      language: string;
      code: string;
      startLine: number;
    }
  | { type: "blockquote"; children: MarkdownBlockNode[]; startLine: number }
  | {
      type: "callout";
      variant: MarkdownCalloutVariant;
      title: string;
      children: MarkdownBlockNode[];
      startLine: number;
    }
  | {
      type: "list";
      ordered: boolean;
      start: number;
      items: MarkdownListItem[];
      startLine: number;
    }
  | {
      type: "table";
      alignments: MarkdownTableAlign[];
      headers: MarkdownInlineNode[][];
      rows: MarkdownInlineNode[][][];
      startLine: number;
    }
  | { type: "thematic_break"; startLine: number };

export interface ParsedMarkdownDocument {
  frontmatter: MarkdownFrontmatter | null;
  blocks: MarkdownBlockNode[];
  headings: WikiTocEntry[];
  firstHeadingText?: string;
  blockedExternalCount: number;
}

export interface MarkdownRenderCallbacks {
  readOnly: boolean;
  onToggleTask?: (sourceLine: number) => void;
  onAnchorClick?: (headingId: string) => void;
  onInternalLinkClick?: (target: string, fragment?: string) => void;
  onWikiLinkClick?: (
    targetPath: string,
    label: string,
    fragment?: string,
  ) => void;
}

const MAX_FRONTMATTER_LINES = 64;
const MAX_FRONTMATTER_TAGS = 64;
const MAX_FRONTMATTER_FIELD_LEN = 256;
const MAX_FRONTMATTER_EMOJI_LEN = 16;
const MAX_BLOCK_DEPTH = 16;
const MAX_INLINE_DEPTH = 12;
export const MAX_TABLE_COLUMNS = 64;
export const MAX_TABLE_ROWS = 2000;
export const MAX_TABLE_CELLS = 20000;
export const MAX_MARKDOWN_LINES = 50000;
export const MAX_TOC_HEADINGS = 2048;
const MAX_LIST_ITEMS = 4096;
const MAX_BLOCKS = 16384;
const MAX_INLINE_NODES = 65536;
export const MAX_MARKDOWN_INPUT_CHARS = 4 * 1024 * 1024;
const MAX_RENDERED_DOM_NODES = 50000;
const MAX_REF_DEFS = 1024;
const MAX_AUTOLINK_CHARS = 2048;
const MAX_REF_KEY_CHARS = 512;
export const MAX_REF_URL_CHARS = 2048;
export const MAX_TOTAL_REF_DEF_CHARS = 128 * 1024;
export const MAX_TOTAL_INLINE_URL_CHARS = 1024 * 1024;

export function exceedsLineLimit(source: string, maxLines: number): boolean {
  let lines = 1;
  let pos = 0;
  while (true) {
    const nl = source.indexOf("\n", pos);
    if (nl < 0) {
      return false;
    }
    lines += 1;
    if (lines > maxLines) {
      return true;
    }
    pos = nl + 1;
  }
}

export function exceedsByteLineLimit(
  bytes: Uint8Array,
  maxLines: number,
): boolean {
  let lines = 1;
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i] === 0x0a) {
      lines += 1;
      if (lines > maxLines) {
        return true;
      }
    }
  }
  return false;
}

export function createBudgetExceededMarkdownDocument(
  reason = "Document exceeds safe Markdown rendering budget (size or line limit). Preview omitted to protect application stability.",
): ParsedMarkdownDocument {
  return {
    frontmatter: null,
    blocks: [
      {
        type: "paragraph",
        startLine: 0,
        children: [{ type: "text", value: reason }],
      },
    ],
    headings: [],
    blockedExternalCount: 0,
  };
}

const DANGEROUS_SCHEMES = new Set([
  "javascript",
  "vbscript",
  "data",
  "file",
  "blob",
]);

const CALLOUT_LABELS: Record<MarkdownCalloutVariant, string> = {
  note: "Note",
  tip: "Tip",
  important: "Important",
  warning: "Warning",
  caution: "Caution",
};

function stripControlChars(input: string): string {
  return input.replace(/[\u0000-\u001F\u007F-\u009F]/g, "");
}

function sanitizeFrontmatterScalar(
  raw: string,
  maxLen: number,
): string | undefined {
  let s = raw.trim();
  if (
    s.length >= 2 &&
    ((s.startsWith('"') && s.endsWith('"')) ||
      (s.startsWith("'") && s.endsWith("'")))
  ) {
    s = s.slice(1, -1);
  }
  const cleaned = stripControlChars(s).trim().slice(0, maxLen);
  return cleaned.length > 0 ? cleaned : undefined;
}

export function parseFrontmatter(raw: string): {
  frontmatter: MarkdownFrontmatter | null;
  bodyLines: string[];
  bodyStartLine: number;
} {
  if (
    raw.length > MAX_MARKDOWN_INPUT_CHARS ||
    exceedsLineLimit(raw, MAX_MARKDOWN_LINES)
  ) {
    return { frontmatter: null, bodyLines: [], bodyStartLine: 0 };
  }
  const allLines = raw.split(/\r?\n/);
  if (allLines.length < 2 || allLines[0] !== "---") {
    return { frontmatter: null, bodyLines: allLines, bodyStartLine: 0 };
  }

  let closeIndex = -1;
  const maxScan = Math.min(allLines.length, MAX_FRONTMATTER_LINES + 2);
  for (let i = 1; i < maxScan; i += 1) {
    const line = allLines[i];
    if (line === "---" || line === "...") {
      closeIndex = i;
      break;
    }
  }
  if (closeIndex < 0) {
    return { frontmatter: null, bodyLines: allLines, bodyStartLine: 0 };
  }

  let title: string | undefined;
  let emoji: string | undefined;
  const tags: string[] = [];
  let inTagsList = false;

  for (let i = 1; i < closeIndex; i += 1) {
    const line = (allLines[i] ?? "").trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    if (inTagsList) {
      if (line.startsWith("- ")) {
        if (tags.length < MAX_FRONTMATTER_TAGS) {
          const tag = sanitizeFrontmatterScalar(
            line.slice(2),
            MAX_FRONTMATTER_FIELD_LEN,
          );
          if (tag) {
            tags.push(tag);
          }
        }
        continue;
      }
      inTagsList = false;
    }
    const colonIdx = line.indexOf(":");
    if (colonIdx <= 0) {
      continue;
    }
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      continue;
    }
    const val = line.slice(colonIdx + 1).trim();
    if (key === "title") {
      title = sanitizeFrontmatterScalar(val, MAX_FRONTMATTER_FIELD_LEN);
    } else if (key === "emoji" || key === "icon") {
      emoji = sanitizeFrontmatterScalar(val, MAX_FRONTMATTER_EMOJI_LEN);
    } else if (key === "tags") {
      if (val.length === 0) {
        inTagsList = true;
      } else if (val.startsWith("[") && val.endsWith("]")) {
        const inner = val.slice(1, -1);
        for (const part of inner.split(",")) {
          if (tags.length >= MAX_FRONTMATTER_TAGS) {
            break;
          }
          const clean = sanitizeFrontmatterScalar(
            part,
            MAX_FRONTMATTER_FIELD_LEN,
          );
          if (clean) {
            tags.push(clean);
          }
        }
      } else {
        const single = sanitizeFrontmatterScalar(
          val,
          MAX_FRONTMATTER_FIELD_LEN,
        );
        if (single && tags.length < MAX_FRONTMATTER_TAGS) {
          tags.push(single);
        }
      }
    }
  }

  const bodyStartLine = closeIndex + 1;
  const hasAny =
    title !== undefined || emoji !== undefined || tags.length > 0;
  return {
    frontmatter: hasAny
      ? {
          title,
          emoji,
          tags,
          rawLineCount: bodyStartLine,
        }
      : null,
    bodyLines: allLines.slice(bodyStartLine),
    bodyStartLine,
  };
}

export function slugifyHeading(
  text: string,
  seen: Map<string, number>,
): string {
  let base = text
    .toLowerCase()
    .replace(/[\s_]+/g, "-")
    .replace(/[^\p{L}\p{N}-]+/gu, "")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "");
  if (!base) {
    base = "section";
  }
  const prev = seen.get(base) ?? 0;
  seen.set(base, prev + 1);
  return prev === 0 ? base : `${base}-${prev}`;
}

function decodeHtmlEntitiesForUrlCheck(input: string): string {
  return input.replace(
    /&(?:#[xX]([0-9a-fA-F]+);?|#([0-9]+);?|([a-zA-Z]+);|([aA][mM][pP])(?![a-zA-Z0-9=]))/g,
    (m, hex, dec, named, legacyAmp) => {
      if (typeof legacyAmp === "string") {
        return "&";
      }
      if (typeof hex === "string") {
        const trimmed = hex.replace(/^0+/, "") || "0";
        if (trimmed.length <= 6) {
          const code = Number.parseInt(trimmed, 16);
          if (Number.isFinite(code) && code >= 0 && code <= 0x10ffff) {
            return String.fromCodePoint(code);
          }
        }
        return m;
      }
      if (typeof dec === "string") {
        const trimmed = dec.replace(/^0+/, "") || "0";
        if (trimmed.length <= 7) {
          const code = Number.parseInt(trimmed, 10);
          if (Number.isFinite(code) && code >= 0 && code <= 0x10ffff) {
            return String.fromCodePoint(code);
          }
        }
        return m;
      }
      switch (String(named ?? "").toLowerCase()) {
        case "colon":
          return ":";
        case "tab":
          return "\t";
        case "newline":
          return "\n";
        case "amp":
          return "&";
        default:
          return m;
      }
    },
  );
}

function percentDecodeOnceSafe(input: string): string {
  return input.replace(/%([0-9a-fA-F]{2})/g, (_m, hex) => {
    const code = Number.parseInt(String(hex), 16);
    return Number.isFinite(code) ? String.fromCharCode(code) : _m;
  });
}

function containsEncodedTraversalOrSeparator(raw: string): boolean {
  const lower = raw.toLowerCase();
  return (
    lower.includes("%2e") ||
    lower.includes("%2f") ||
    lower.includes("%5c") ||
    lower.includes("%00")
  );
}

function hasForbiddenPercentEncoding(raw: string): boolean {
  if (containsEncodedTraversalOrSeparator(raw)) {
    return true;
  }
  let cur = raw;
  let converged = false;
  for (let pass = 0; pass < 4; pass += 1) {
    const decoded = percentDecodeOnceSafe(cur);
    if (
      decoded.includes("\\") ||
      /[\u0000-\u001F\u007F-\u009F]/.test(decoded) ||
      containsEncodedTraversalOrSeparator(decoded)
    ) {
      return true;
    }
    if (decoded === cur) {
      converged = true;
      break;
    }
    cur = decoded;
  }
  if (!converged) {
    const next = percentDecodeOnceSafe(cur);
    if (next !== cur || containsEncodedTraversalOrSeparator(next)) {
      return true;
    }
  }
  return false;
}

function normalizeUrlForSchemeCheck(raw: string): {
  normalized: string;
  failClosed: boolean;
} {
  let cur = raw;
  let converged = false;
  for (let pass = 0; pass < 16; pass += 1) {
    const decodedEnt = decodeHtmlEntitiesForUrlCheck(cur);
    const decodedPct = percentDecodeOnceSafe(decodedEnt);
    const stripped = decodedPct.replace(/[\u0000-\u0020\u007F-\u009F]/g, "");
    if (stripped === cur) {
      converged = true;
      break;
    }
    cur = stripped;
  }
  const normalized = cur.toLowerCase();
  const failClosed =
    !converged &&
    (normalized.includes("&#") ||
      normalized.includes("&colon") ||
      normalized.includes("&amp") ||
      normalized.includes("%"));
  return { normalized, failClosed };
}

function extractScheme(normalizedLower: string): string | null {
  const colonIdx = normalizedLower.indexOf(":");
  if (colonIdx <= 0) {
    return null;
  }
  const slashIdx = normalizedLower.indexOf("/");
  const hashIdx = normalizedLower.indexOf("#");
  if (
    (slashIdx >= 0 && colonIdx > slashIdx) ||
    (hashIdx >= 0 && colonIdx > hashIdx)
  ) {
    return null;
  }
  const candidate = normalizedLower.slice(0, colonIdx);
  if (/^[a-z][a-z0-9+.-]*$/.test(candidate)) {
    return candidate;
  }
  return null;
}

export function classifyMarkdownUrl(rawUrl: string): {
  kind: MarkdownLinkKind;
  target: string;
  fragment?: string;
} {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { kind: "blocked_dangerous", target: "" };
  }

  const { normalized, failClosed } = normalizeUrlForSchemeCheck(trimmed);
  if (failClosed) {
    return { kind: "blocked_dangerous", target: trimmed };
  }
  if (
    normalized.startsWith("//") ||
    normalized.startsWith("\\\\") ||
    trimmed.startsWith("\\")
  ) {
    return { kind: "blocked_external", target: trimmed };
  }

  const scheme = extractScheme(normalized);
  if (scheme !== null) {
    if (DANGEROUS_SCHEMES.has(scheme)) {
      return { kind: "blocked_dangerous", target: trimmed };
    }
    return { kind: "blocked_external", target: trimmed };
  }

  const beforeDelim = normalized.split(/[\/#]/)[0] ?? "";
  if (beforeDelim.includes(":")) {
    return { kind: "blocked_dangerous", target: trimmed };
  }

  if (
    /[\u0000-\u001F\u007F-\u009F]/.test(trimmed) ||
    trimmed.includes("\\") ||
    normalized.includes("\\") ||
    containsEncodedTraversalOrSeparator(trimmed) ||
    containsEncodedTraversalOrSeparator(normalized) ||
    hasForbiddenPercentEncoding(trimmed) ||
    (!trimmed.includes("..") && normalized.includes(".."))
  ) {
    return { kind: "blocked_dangerous", target: trimmed };
  }

  if (trimmed.startsWith("#")) {
    const slug = slugifyHeading(trimmed.slice(1), new Map());
    return { kind: "anchor", target: slug, fragment: slug };
  }

  const hashIdx = trimmed.indexOf("#");
  if (hashIdx >= 0) {
    const pathPart = trimmed.slice(0, hashIdx).trim();
    const fragRaw = trimmed.slice(hashIdx + 1).trim();
    const fragment = fragRaw
      ? slugifyHeading(fragRaw, new Map())
      : undefined;
    return { kind: "internal_md", target: pathPart, fragment };
  }

  return { kind: "internal_md", target: trimmed };
}

interface CachedRefLinkDef {
  rawUrl: string;
  classified: { kind: MarkdownLinkKind; target: string; fragment?: string };
}

interface ParseContext {
  seenSlugs: Map<string, number>;
  headings: WikiTocEntry[];
  refLinks: Map<string, CachedRefLinkDef>;
  maxRefKeyLen: number;
  totalRefDefChars: number;
  inlineUrlChars: number;
  tableCellCount: number;
  firstHeadingText?: string;
  blockedExternalCount: number;
  blockCount: number;
  inlineNodeCount: number;
}

function tryConsumeInlineUrlChars(ctx: ParseContext, len: number): boolean {
  if (ctx.inlineUrlChars + len > MAX_TOTAL_INLINE_URL_CHARS) {
    return false;
  }
  ctx.inlineUrlChars += len;
  return true;
}

function sanitizeCodeLanguage(info: string): string {
  const firstToken = info.trim().split(/\s+/)[0] ?? "";
  const match = firstToken.match(/^[A-Za-z0-9_+#.-]+/);
  return (match ? match[0] : "").slice(0, 32);
}

function parseFenceOpen(
  line: string,
): { marker: string; count: number; language: string } | null {
  const m = line.match(/^( {0,3})(`{3,}|~{3,})(.*)$/);
  if (!m) {
    return null;
  }
  const fence = m[2] ?? "";
  const info = m[3] ?? "";
  const marker = fence[0] ?? "`";
  if (marker === "`" && info.includes("`")) {
    return null;
  }
  return {
    marker,
    count: fence.length,
    language: sanitizeCodeLanguage(info),
  };
}

function isFenceClose(line: string, marker: string, minLen: number): boolean {
  const trimmed = line.replace(/^ {0,3}/, "");
  let count = 0;
  while (count < trimmed.length && trimmed[count] === marker) {
    count += 1;
  }
  return count >= minLen && trimmed.slice(count).trim().length === 0;
}

function isThematicBreak(line: string): boolean {
  const compact = line.replace(/\s+/g, "");
  if (compact.length < 3) {
    return false;
  }
  const ch = compact[0];
  if (ch !== "-" && ch !== "*" && ch !== "_") {
    return false;
  }
  for (let i = 1; i < compact.length; i += 1) {
    if (compact[i] !== ch) {
      return false;
    }
  }
  return true;
}

function parseAtxHeading(
  line: string,
): { depth: 1 | 2 | 3 | 4 | 5 | 6; content: string } | null {
  const m = line.match(/^ {0,3}(#{1,6})(?:[ \t]+(.*))?$/);
  if (!m) {
    return null;
  }
  const hashes = m[1] ?? "#";
  let content = (m[2] ?? "").trim();
  content = content.replace(/(?:^|[ \t])#+$/, "").trim();
  const depth = hashes.length as 1 | 2 | 3 | 4 | 5 | 6;
  return { depth, content };
}

function isQuotedRefTitle(s: string): boolean {
  const t = s.trim();
  return (
    t.length >= 2 &&
    ((t.startsWith('"') && t.endsWith('"')) ||
      (t.startsWith("'") && t.endsWith("'")) ||
      (t.startsWith("(") && t.endsWith(")")))
  );
}

function parseRefLinkDef(line: string): { key: string; url: string } | null {
  const trimmed = line.trim();
  if (!trimmed.startsWith("[")) {
    return null;
  }
  const idx = trimmed.indexOf("]:");
  if (idx <= 1) {
    return null;
  }
  const label = trimmed.slice(1, idx).trim().toLowerCase();
  if (
    !label ||
    label.length > MAX_REF_KEY_CHARS ||
    label.includes("[") ||
    label.includes("]")
  ) {
    return null;
  }
  const rest = trimmed.slice(idx + 2).trim();
  if (!rest) {
    return null;
  }
  let url = "";
  if (rest.startsWith("<")) {
    const gt = rest.indexOf(">");
    url = gt > 1 ? rest.slice(1, gt).trim() : "";
  } else {
    const wsMatch = rest.match(/\s/);
    if (wsMatch && wsMatch.index !== undefined) {
      const trailing = rest.slice(wsMatch.index).trimStart();
      if (isQuotedRefTitle(trailing)) {
        url = rest.slice(0, wsMatch.index);
      } else {
        // Preserve embedded tabs/whitespace so `[z]: java\tscript:alert(1)` is blocked instead of truncated.
        url = rest;
      }
    } else {
      url = rest;
    }
  }
  return url && url.length <= MAX_REF_URL_CHARS ? { key: label, url } : null;
}

function splitTableCells(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith("|")) {
    trimmed = trimmed.slice(1);
  }
  if (trimmed.endsWith("|") && !trimmed.endsWith("\\|")) {
    trimmed = trimmed.slice(0, -1);
  }
  const cells: string[] = [];
  let cur = "";
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i] ?? "";
    if (ch === "\\" && trimmed[i + 1] === "|") {
      cur += "|";
      i += 1;
    } else if (ch === "|") {
      cells.push(cur.trim());
      cur = "";
      if (cells.length >= MAX_TABLE_COLUMNS) {
        break;
      }
    } else {
      cur += ch;
    }
  }
  if (cells.length < MAX_TABLE_COLUMNS) {
    cells.push(cur.trim());
  }
  return cells;
}

function parseTableSeparator(line: string): MarkdownTableAlign[] | null {
  if (!line.includes("|") && !line.includes("-")) {
    return null;
  }
  const cells = splitTableCells(line);
  if (cells.length === 0) {
    return null;
  }
  const aligns: MarkdownTableAlign[] = [];
  for (const raw of cells) {
    const c = raw.trim();
    if (!c || !/^:?-+:?$/.test(c)) {
      return null;
    }
    const left = c.startsWith(":");
    const right = c.endsWith(":");
    if (left && right) {
      aligns.push("center");
    } else if (left) {
      aligns.push("left");
    } else if (right) {
      aligns.push("right");
    } else {
      aligns.push(null);
    }
  }
  return aligns;
}

interface ParsedListMarker {
  indent: number;
  ordered: boolean;
  start: number;
  checked: boolean | null;
  content: string;
}

function parseListMarker(line: string): ParsedListMarker | null {
  let indent = 0;
  while (indent < line.length && line[indent] === " ") {
    indent += 1;
  }
  if (indent > 3) {
    return null;
  }
  const rest = line.slice(indent);
  let ordered = false;
  let start = 1;
  let afterMarker = "";

  const ulMatch = rest.match(/^[-*+] (.*)$/);
  if (ulMatch) {
    ordered = false;
    start = 1;
    afterMarker = ulMatch[1] ?? "";
  } else {
    const olMatch = rest.match(/^(\d{1,9})[.)] (.*)$/);
    if (!olMatch) {
      return null;
    }
    ordered = true;
    start = Number.parseInt(olMatch[1] ?? "1", 10);
    afterMarker = olMatch[2] ?? "";
  }

  let checked: boolean | null = null;
  let content = afterMarker;
  const taskMatch = afterMarker.match(/^\[([ xX])\](?:\s+(.*))?$/);
  if (taskMatch) {
    const box = taskMatch[1] ?? " ";
    checked = box === "x" || box === "X";
    content = taskMatch[2] ?? "";
  }

  return { indent, ordered, start, checked, content };
}

function flattenInlineText(nodes: MarkdownInlineNode[]): string {
  let out = "";
  for (const node of nodes) {
    switch (node.type) {
      case "text":
        out += node.value;
        break;
      case "strong":
      case "emphasis":
      case "strikethrough":
      case "link":
        out += flattenInlineText(node.children);
        break;
      case "inline_code":
        out += node.value;
        break;
      case "wikilink":
        out += node.label;
        break;
      case "image_blocked":
        out += node.alt;
        break;
      case "line_break":
        out += " ";
        break;
    }
  }
  return out;
}

function pushTextNode(out: MarkdownInlineNode[], chunk: string): void {
  if (!chunk) {
    return;
  }
  const last = out[out.length - 1];
  if (last && last.type === "text") {
    last.value += chunk;
  } else {
    out.push({ type: "text", value: chunk });
  }
}

class NextCursor {
  private pos = -1;
  private initialized = false;

  public findFrom(haystack: string, from: number, needle: string): number {
    if (from > haystack.length) {
      return -1;
    }
    if (this.initialized) {
      if (this.pos === -1) {
        return -1;
      }
      if (this.pos >= from) {
        return this.pos;
      }
    }
    this.initialized = true;
    this.pos = haystack.indexOf(needle, from);
    return this.pos;
  }
}

class BacktickRunIndex {
  private readonly runsByLen = new Map<number, number[]>();
  private readonly cursors = new Map<number, number>();

  public constructor(input: string) {
    let k = 0;
    while (k < input.length) {
      if (input[k] === "`") {
        const start = k;
        while (k < input.length && input[k] === "`") {
          k += 1;
        }
        const len = k - start;
        let list = this.runsByLen.get(len);
        if (!list) {
          list = [];
          this.runsByLen.set(len, list);
        }
        list.push(start);
      } else {
        k += 1;
      }
    }
  }

  public findNextExactRun(len: number, minPos: number): number {
    const list = this.runsByLen.get(len);
    if (!list) {
      return -1;
    }
    let cursor = this.cursors.get(len) ?? 0;
    while (cursor < list.length && (list[cursor] ?? -1) < minPos) {
      cursor += 1;
    }
    this.cursors.set(len, cursor);
    return cursor < list.length ? (list[cursor] ?? -1) : -1;
  }
}

function computeParenMatches(input: string): Map<number, number> {
  const stack: number[] = [];
  const matches = new Map<number, number>();
  for (let k = 0; k < input.length; k += 1) {
    const ch = input[k];
    if (ch === "\\" && k + 1 < input.length) {
      k += 1;
      continue;
    }
    if (ch === "(") {
      stack.push(k);
    } else if (ch === ")") {
      const openIdx = stack.pop();
      if (openIdx !== undefined) {
        matches.set(openIdx, k);
      }
    }
  }
  return matches;
}

function findBalancedClosingParenBounded(
  input: string,
  openParenIdx: number,
  cacheRef: { map: Map<number, number> | null },
): number {
  if (cacheRef.map !== null) {
    return cacheRef.map.get(openParenIdx) ?? -1;
  }
  let depth = 0;
  const limit = Math.min(openParenIdx + 1 + 128, input.length);
  for (let k = openParenIdx + 1; k < limit; k += 1) {
    const ch = input[k];
    if (ch === "\\" && k + 1 < input.length) {
      k += 1;
      continue;
    }
    if (ch === "(") {
      depth += 1;
    } else if (ch === ")") {
      if (depth === 0) {
        return k;
      }
      depth -= 1;
    }
  }
  if (limit === input.length) {
    return -1;
  }
  cacheRef.map = computeParenMatches(input);
  return cacheRef.map.get(openParenIdx) ?? -1;
}

function extractInlineLinkDestination(rawField: string): string {
  const trimmed = rawField.trim();
  if (trimmed.startsWith("<")) {
    const gt = trimmed.indexOf(">");
    return gt > 1 ? trimmed.slice(1, gt).trim() : "";
  }
  for (const quote of ['"', "'"]) {
    const qIdx = trimmed.indexOf(quote);
    if (
      qIdx > 0 &&
      trimmed.endsWith(quote) &&
      trimmed.slice(0, qIdx).endsWith(" ")
    ) {
      return trimmed.slice(0, qIdx).trimEnd();
    }
  }
  return trimmed;
}

function parseInlines(
  input: string,
  ctx: ParseContext,
  depth: number,
): MarkdownInlineNode[] {
  if (depth >= MAX_INLINE_DEPTH || ctx.inlineNodeCount >= MAX_INLINE_NODES) {
    return input ? [{ type: "text", value: input }] : [];
  }

  const out: MarkdownInlineNode[] = [];
  let i = 0;

  // Monotonic O(n) lookahead cursors + lazy paren/backtick indices prevent quadratic CPU/heap blowup.
  const nextLBracket = new NextCursor();
  const nextRBracket = new NextCursor();
  const nextRefRBracket = new NextCursor();
  const nextRParen = new NextCursor();
  const nextDoubleRBracket = new NextCursor();
  const nextNewline = new NextCursor();
  const nextLt = new NextCursor();
  const nextGt = new NextCursor();
  const nextDStar = new NextCursor();
  const nextDUnder = new NextCursor();
  const nextDTilde = new NextCursor();
  const nextStar = new NextCursor();
  const nextUnder = new NextCursor();
  let backtickIndex: BacktickRunIndex | null = null;
  const parenCache: { map: Map<number, number> | null } = { map: null };

  while (i < input.length) {
    if (ctx.inlineNodeCount >= MAX_INLINE_NODES) {
      pushTextNode(out, input.slice(i));
      break;
    }
    const ch = input[i] ?? "";

    // 1. Backslash escape
    if (ch === "\\" && i + 1 < input.length) {
      const next = input[i + 1] ?? "";
      if (/^[!"#$%&'()*+,\-./:;<=>?@[\\\]^_`{|}~]$/.test(next)) {
        pushTextNode(out, next);
        i += 2;
        continue;
      }
    }

    // 2. Inline code span (CommonMark §6.1: backtick strings are atomic and match exact length)
    if (ch === "`") {
      let tickCount = 0;
      while (i + tickCount < input.length && input[i + tickCount] === "`") {
        tickCount += 1;
      }
      if (backtickIndex === null) {
        backtickIndex = new BacktickRunIndex(input);
      }
      const closeIdx = backtickIndex.findNextExactRun(tickCount, i + tickCount);
      if (closeIdx >= 0) {
        let code = input.slice(i + tickCount, closeIdx);
        if (
          code.length >= 2 &&
          code.startsWith(" ") &&
          code.endsWith(" ") &&
          code.trim().length > 0
        ) {
          code = code.slice(1, -1);
        }
        ctx.inlineNodeCount += 1;
        out.push({ type: "inline_code", value: code });
        i = closeIdx + tickCount;
        continue;
      }
      pushTextNode(out, input.slice(i, i + tickCount));
      i += tickCount;
      continue;
    }

    // 3. Images `![alt](url)`, reference-style `![alt][ref]` / `![alt][]`, or shortcut `![ref]`
    //    -> ALWAYS blocked placeholder (zero <img> tags, zero network fetches)
    if (ch === "!" && input[i + 1] === "[") {
      const altEnd = nextRBracket.findFrom(input, i + 2, "]");
      if (altEnd >= 0) {
        if (input[altEnd + 1] === "(") {
          const urlEnd = nextRParen.findFrom(input, altEnd + 2, ")");
          if (urlEnd >= 0) {
            const alt = input.slice(i + 2, altEnd);
            const rawSrc = extractInlineLinkDestination(
              input.slice(altEnd + 2, urlEnd),
            );
            ctx.blockedExternalCount += 1;
            ctx.inlineNodeCount += 1;
            const boundedSrc = tryConsumeInlineUrlChars(ctx, rawSrc.length)
              ? rawSrc
              : "";
            out.push({
              type: "image_blocked",
              alt,
              rawUrl: boundedSrc,
              reason: "External/embedded media blocked by zero-knowledge policy",
            });
            i = urlEnd + 1;
            continue;
          }
        } else if (input[altEnd + 1] === "[") {
          const refEnd = nextRefRBracket.findFrom(input, altEnd + 2, "]");
          if (refEnd >= 0) {
            const alt = input.slice(i + 2, altEnd);
            const refSpanLen = refEnd - (altEnd + 2);
            const refRaw =
              refSpanLen <= MAX_REF_KEY_CHARS
                ? input.slice(altEnd + 2, refEnd).trim()
                : "";
            const keySrc =
              refRaw || (alt.length <= MAX_REF_KEY_CHARS ? alt.trim() : "");
            let resolvedUrl = keySrc;
            if (
              ctx.refLinks.size > 0 &&
              keySrc.length > 0 &&
              keySrc.length <= ctx.maxRefKeyLen
            ) {
              const lowerKey = keySrc.toLowerCase();
              resolvedUrl = ctx.refLinks.get(lowerKey)?.rawUrl ?? lowerKey;
            }
            ctx.blockedExternalCount += 1;
            ctx.inlineNodeCount += 1;
            const boundedUrl = tryConsumeInlineUrlChars(ctx, resolvedUrl.length)
              ? resolvedUrl
              : "";
            out.push({
              type: "image_blocked",
              alt,
              rawUrl: boundedUrl,
              reason: "External/embedded media blocked by zero-knowledge policy",
            });
            i = refEnd + 1;
            continue;
          }
        } else if (
          ctx.refLinks.size > 0 &&
          altEnd - (i + 2) <= MAX_REF_KEY_CHARS
        ) {
          const innerLBracket = nextLBracket.findFrom(input, i + 2, "[");
          if (!(innerLBracket >= 0 && innerLBracket < altEnd)) {
            const alt = input.slice(i + 2, altEnd);
            const trimmedAlt = alt.trim();
            if (
              trimmedAlt.length > 0 &&
              trimmedAlt.length <= ctx.maxRefKeyLen
            ) {
              const shortcutKey = trimmedAlt.toLowerCase();
              const cached = ctx.refLinks.get(shortcutKey);
              if (cached !== undefined) {
                ctx.blockedExternalCount += 1;
                ctx.inlineNodeCount += 1;
                const boundedUrl = tryConsumeInlineUrlChars(
                  ctx,
                  cached.rawUrl.length,
                )
                  ? cached.rawUrl
                  : "";
                out.push({
                  type: "image_blocked",
                  alt,
                  rawUrl: boundedUrl,
                  reason:
                    "External/embedded media blocked by zero-knowledge policy",
                });
                i = altEnd + 1;
                continue;
              }
            }
          }
        }
      }
    }

    // 4. Wikilink `[[target|label]]`
    if (ch === "[" && input[i + 1] === "[") {
      const closeIdx = nextDoubleRBracket.findFrom(input, i + 2, "]]");
      if (closeIdx >= 0) {
        const nlIdx = nextNewline.findFrom(input, i + 2, "\n");
        const hasNlBeforeClose = nlIdx >= 0 && nlIdx < closeIdx;
        if (!hasNlBeforeClose) {
          const inner = input.slice(i + 2, closeIdx);
          if (inner.trim().length > 0) {
            const pipeIdx = inner.indexOf("|");
            const rawTarget = (
              pipeIdx >= 0 ? inner.slice(0, pipeIdx) : inner
            ).trim();
            const customLabel =
              pipeIdx >= 0 ? inner.slice(pipeIdx + 1).trim() : "";
            const classified = classifyMarkdownUrl(rawTarget);
            ctx.inlineNodeCount += 1;
            if (
              classified.kind === "internal_md" ||
              classified.kind === "anchor"
            ) {
              if (tryConsumeInlineUrlChars(ctx, rawTarget.length)) {
                out.push({
                  type: "wikilink",
                  rawTarget,
                  targetPath:
                    classified.kind === "anchor" ? "" : classified.target,
                  fragment: classified.fragment,
                  label: customLabel || rawTarget,
                });
              } else {
                out.push({ type: "text", value: customLabel || rawTarget });
              }
            } else {
              ctx.blockedExternalCount += 1;
              const boundedTarget = tryConsumeInlineUrlChars(
                ctx,
                rawTarget.length,
              )
                ? rawTarget
                : "";
              out.push({
                type: "link",
                rawUrl: boundedTarget,
                kind: classified.kind,
                target: boundedTarget,
                children: [{ type: "text", value: customLabel || rawTarget }],
              });
            }
            i = closeIdx + 2;
            continue;
          }
        }
      }
    }

    // 5. Inline or reference link `[label](url)` / `[label][ref]`
    if (ch === "[") {
      const labelEnd = nextRBracket.findFrom(input, i + 1, "]");
      if (labelEnd >= 0) {
        if (input[labelEnd + 1] === "(") {
          const urlEnd = findBalancedClosingParenBounded(
            input,
            labelEnd + 1,
            parenCache,
          );
          if (urlEnd >= 0) {
            const labelRaw = input.slice(i + 1, labelEnd);
            const rawUrl = extractInlineLinkDestination(
              input.slice(labelEnd + 2, urlEnd),
            );
            const classified = classifyMarkdownUrl(rawUrl);
            const isBlocked =
              classified.kind === "blocked_external" ||
              classified.kind === "blocked_dangerous";
            if (isBlocked) {
              ctx.blockedExternalCount += 1;
            }
            ctx.inlineNodeCount += 1;
            const children = parseInlines(labelRaw, ctx, depth + 1);
            const withinBudget = tryConsumeInlineUrlChars(
              ctx,
              rawUrl.length + classified.target.length,
            );
            if (!isBlocked && !withinBudget) {
              out.push(...children);
            } else {
              out.push({
                type: "link",
                rawUrl: withinBudget ? rawUrl : "",
                kind: classified.kind,
                target: withinBudget ? classified.target : "",
                fragment: classified.fragment,
                children,
              });
            }
            i = urlEnd + 1;
            continue;
          }
        } else if (ctx.refLinks.size > 0 && input[labelEnd + 1] === "[") {
          const innerLBracket = nextLBracket.findFrom(input, i + 1, "[");
          if (!(innerLBracket >= 0 && innerLBracket < labelEnd)) {
            const refEnd = nextRefRBracket.findFrom(input, labelEnd + 2, "]");
            if (refEnd >= 0 && refEnd - (labelEnd + 2) <= MAX_REF_KEY_CHARS) {
              const refRaw = input.slice(labelEnd + 2, refEnd).trim();
              const labelLen = labelEnd - (i + 1);
              let labelRaw: string | null = null;
              let keySrc = refRaw;
              if (!keySrc && labelLen <= MAX_REF_KEY_CHARS) {
                labelRaw = input.slice(i + 1, labelEnd);
                keySrc = labelRaw.trim();
              }
              if (keySrc.length > 0 && keySrc.length <= ctx.maxRefKeyLen) {
                const key = keySrc.toLowerCase();
                const cached = ctx.refLinks.get(key);
                if (cached !== undefined) {
                  if (labelRaw === null) {
                    labelRaw = input.slice(i + 1, labelEnd);
                  }
                  const classified = cached.classified;
                  const isBlocked =
                    classified.kind === "blocked_external" ||
                    classified.kind === "blocked_dangerous";
                  if (isBlocked) {
                    ctx.blockedExternalCount += 1;
                  }
                  ctx.inlineNodeCount += 1;
                  const children = parseInlines(labelRaw, ctx, depth + 1);
                  const withinBudget = tryConsumeInlineUrlChars(
                    ctx,
                    cached.rawUrl.length + classified.target.length,
                  );
                  if (!isBlocked && !withinBudget) {
                    out.push(...children);
                  } else {
                    out.push({
                      type: "link",
                      rawUrl: withinBudget ? cached.rawUrl : "",
                      kind: classified.kind,
                      target: withinBudget ? classified.target : "",
                      fragment: classified.fragment,
                      children,
                    });
                  }
                  i = refEnd + 1;
                  continue;
                }
              }
            }
          }
        }
      }
    }

    // 6. Angle-bracket autolinks `<scheme:...>` -> strictly blocked badge (raw HTML falls through to literal text)
    //    Per CommonMark §6.5, an autolink cannot contain `<`, whitespace, or newlines.
    if (ch === "<") {
      const gtIdx = nextGt.findFrom(input, i + 1, ">");
      if (gtIdx > i + 1 && gtIdx - (i + 1) <= MAX_AUTOLINK_CHARS) {
        const ltIdx = nextLt.findFrom(input, i + 1, "<");
        if (!(ltIdx >= 0 && ltIdx < gtIdx)) {
          const candidate = input.slice(i + 1, gtIdx);
          if (!/\s/.test(candidate)) {
            const { normalized, failClosed } =
              normalizeUrlForSchemeCheck(candidate);
            if (failClosed || extractScheme(normalized) !== null) {
              const classified = classifyMarkdownUrl(candidate);
              ctx.blockedExternalCount += 1;
              ctx.inlineNodeCount += 1;
              const withinBudget = tryConsumeInlineUrlChars(
                ctx,
                candidate.length,
              );
              out.push({
                type: "link",
                rawUrl: withinBudget ? candidate : "",
                kind:
                  classified.kind === "blocked_dangerous"
                    ? "blocked_dangerous"
                    : "blocked_external",
                target: withinBudget ? candidate : "",
                children: [{ type: "text", value: candidate }],
              });
              i = gtIdx + 1;
              continue;
            }
          }
        }
      }
    }

    // 7. Strong `**...**` or `__...__`
    if (
      (ch === "*" && input[i + 1] === "*") ||
      (ch === "_" && input[i + 1] === "_")
    ) {
      const delim = ch + ch;
      const endIdx =
        ch === "*"
          ? nextDStar.findFrom(input, i + 2, delim)
          : nextDUnder.findFrom(input, i + 2, delim);
      if (endIdx > i + 2) {
        ctx.inlineNodeCount += 1;
        out.push({
          type: "strong",
          children: parseInlines(input.slice(i + 2, endIdx), ctx, depth + 1),
        });
        i = endIdx + 2;
        continue;
      }
    }

    // 8. Strikethrough `~~...~~`
    if (ch === "~" && input[i + 1] === "~") {
      const endIdx = nextDTilde.findFrom(input, i + 2, "~~");
      if (endIdx > i + 2) {
        ctx.inlineNodeCount += 1;
        out.push({
          type: "strikethrough",
          children: parseInlines(input.slice(i + 2, endIdx), ctx, depth + 1),
        });
        i = endIdx + 2;
        continue;
      }
    }

    // 9. Emphasis `*...*` or `_..._`
    if (ch === "*" || ch === "_") {
      const prevChar = i > 0 ? (input[i - 1] ?? "") : "";
      if (!(ch === "_" && /[A-Za-z0-9]/.test(prevChar))) {
        const endIdx =
          ch === "*"
            ? nextStar.findFrom(input, i + 1, "*")
            : nextUnder.findFrom(input, i + 1, "_");
        if (
          endIdx > i + 1 &&
          input[i + 1] !== " " &&
          input[endIdx - 1] !== " "
        ) {
          const inner = input.slice(i + 1, endIdx);
          ctx.inlineNodeCount += 1;
          out.push({
            type: "emphasis",
            children: parseInlines(inner, ctx, depth + 1),
          });
          i = endIdx + 1;
          continue;
        }
      }
    }

    // 10. Hard line break
    if (ch === "\n") {
      ctx.inlineNodeCount += 1;
      out.push({ type: "line_break" });
      i += 1;
      continue;
    }

    // Default literal character (raw HTML tags stay strictly literal text!)
    pushTextNode(out, ch);
    i += 1;
  }

  return out;
}

interface IndexedLine {
  lineNo: number;
  text: string;
}

/**
 * Matches a CommonMark §5.1 blockquote marker: 0..=3 leading ASCII spaces followed by `>`,
 * stripping at most one immediately following ASCII space.
 */
function stripBlockquoteMarker(line: string): string | null {
  let leadingSpaces = 0;
  while (leadingSpaces < line.length && line[leadingSpaces] === " ") {
    leadingSpaces += 1;
  }
  if (leadingSpaces > 3 || line[leadingSpaces] !== ">") {
    return null;
  }
  const afterGt = line.slice(leadingSpaces + 1);
  return afterGt.startsWith(" ") ? afterGt.slice(1) : afterGt;
}

function isBlockStarter(lines: IndexedLine[], idx: number): boolean {
  const entry = lines[idx];
  if (!entry) {
    return true;
  }
  const line = entry.text;
  const trimmed = line.trim();
  if (!trimmed) {
    return true;
  }
  if (
    parseFenceOpen(line) !== null ||
    parseAtxHeading(line) !== null ||
    isThematicBreak(line) ||
    stripBlockquoteMarker(line) !== null ||
    parseListMarker(line) !== null
  ) {
    return true;
  }
  const next = lines[idx + 1];
  if (next && line.includes("|") && parseTableSeparator(next.text) !== null) {
    return true;
  }
  return false;
}

function parseBlocks(
  lines: IndexedLine[],
  ctx: ParseContext,
  depth: number,
): MarkdownBlockNode[] {
  const blocks: MarkdownBlockNode[] = [];
  let i = 0;

  while (i < lines.length && ctx.blockCount < MAX_BLOCKS) {
    const prevI = i;
    const current = lines[i];
    if (!current) {
      break;
    }
    const { lineNo, text: line } = current;
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
    } else if (depth === 0 && parseRefLinkDef(line) !== null) {
      i += 1;
    } else {
      const fence = parseFenceOpen(line);
      const isIndentedCode =
        !fence && (line.startsWith("    ") || line.startsWith("\t"));
      const heading = !fence && !isIndentedCode ? parseAtxHeading(line) : null;

      if (fence) {
        // 1. Fenced code block
        i += 1;
        const codeLines: string[] = [];
        while (i < lines.length) {
          const curLine = lines[i]?.text ?? "";
          if (isFenceClose(curLine, fence.marker, fence.count)) {
            i += 1;
            break;
          }
          codeLines.push(curLine);
          i += 1;
        }
        ctx.blockCount += 1;
        blocks.push({
          type: "code_block",
          language: fence.language,
          code: codeLines.join("\n"),
          startLine: lineNo,
        });
      } else if (isIndentedCode) {
        // 2. Indented code block (4 spaces or leading tab)
        const codeLines: string[] = [];
        while (i < lines.length) {
          const curLine = lines[i]?.text ?? "";
          if (curLine.startsWith("    ")) {
            codeLines.push(curLine.slice(4));
            i += 1;
          } else if (curLine.startsWith("\t")) {
            codeLines.push(curLine.slice(1));
            i += 1;
          } else if (curLine.trim().length === 0) {
            codeLines.push("");
            i += 1;
          } else {
            break;
          }
        }
        while (codeLines.length > 0 && codeLines[codeLines.length - 1] === "") {
          codeLines.pop();
        }
        ctx.blockCount += 1;
        blocks.push({
          type: "code_block",
          language: "",
          code: codeLines.join("\n"),
          startLine: lineNo,
        });
      } else if (heading) {
        // 3. ATX Heading
        const children = parseInlines(heading.content, ctx, 0);
        const plainText = flattenInlineText(children);
        const id = slugifyHeading(plainText, ctx.seenSlugs);
        if (
          heading.depth === 1 &&
          ctx.firstHeadingText === undefined &&
          plainText.trim().length > 0
        ) {
          ctx.firstHeadingText = plainText.trim();
        }
        if (ctx.headings.length < MAX_TOC_HEADINGS) {
          ctx.headings.push({
            depth: heading.depth,
            id,
            text: plainText,
            sourceLine: lineNo,
          });
        }
        ctx.blockCount += 1;
        blocks.push({
          type: "heading",
          depth: heading.depth,
          id,
          text: plainText,
          children,
          startLine: lineNo,
        });
        i += 1;
      } else if (isThematicBreak(line)) {
        // 4. Thematic break
        ctx.blockCount += 1;
        blocks.push({ type: "thematic_break", startLine: lineNo });
        i += 1;
      } else if (stripBlockquoteMarker(line) !== null) {
        // 5. Blockquote / GFM Callout
        const quoted: IndexedLine[] = [];
        while (i < lines.length) {
          const entry = lines[i];
          if (!entry) {
            break;
          }
          const stripped = stripBlockquoteMarker(entry.text);
          if (stripped === null) {
            break;
          }
          quoted.push({ lineNo: entry.lineNo, text: stripped });
          i += 1;
        }
        ctx.blockCount += 1;
        if (depth + 1 >= MAX_BLOCK_DEPTH) {
          blocks.push({
            type: "blockquote",
            children: [
              {
                type: "paragraph",
                children: [
                  {
                    type: "text",
                    value: quoted.map((q) => q.text).join("\n"),
                  },
                ],
                startLine: lineNo,
              },
            ],
            startLine: lineNo,
          });
        } else {
          const firstQuoted = quoted[0];
          const calloutMatch = firstQuoted?.text
            .trim()
            .match(/^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\](?:\s+(.*))?$/i);
          if (calloutMatch && firstQuoted) {
            const variant = (
              calloutMatch[1] ?? "note"
            ).toLowerCase() as MarkdownCalloutVariant;
            const customTitle = (calloutMatch[2] ?? "").trim();
            const title = customTitle || CALLOUT_LABELS[variant];
            const innerBlocks = parseBlocks(quoted.slice(1), ctx, depth + 1);
            blocks.push({
              type: "callout",
              variant,
              title,
              children: innerBlocks,
              startLine: lineNo,
            });
          } else {
            blocks.push({
              type: "blockquote",
              children: parseBlocks(quoted, ctx, depth + 1),
              startLine: lineNo,
            });
          }
        }
      } else {
        const nextLine = lines[i + 1];
        const tableAlignments =
          nextLine && line.includes("|")
            ? parseTableSeparator(nextLine.text)
            : null;
        const firstMarker = tableAlignments ? null : parseListMarker(line);

        if (tableAlignments) {
          // 6. GFM Pipe Table (bounded by cumulative MAX_TABLE_CELLS across all tables)
          const colCount = tableAlignments.length;
          if (ctx.tableCellCount + colCount > MAX_TABLE_CELLS) {
            i += 2;
            while (i < lines.length) {
              const rowText = lines[i]?.text ?? "";
              if (!rowText.trim() || !rowText.includes("|")) {
                break;
              }
              i += 1;
            }
          } else {
            ctx.tableCellCount += colCount;
            const rawHeaders = splitTableCells(line);
            const headers: MarkdownInlineNode[][] = [];
            for (let c = 0; c < colCount; c += 1) {
              headers.push(parseInlines(rawHeaders[c] ?? "", ctx, 0));
            }
            i += 2;
            const rows: MarkdownInlineNode[][][] = [];
            while (i < lines.length && rows.length < MAX_TABLE_ROWS) {
              const rowText = lines[i]?.text ?? "";
              if (!rowText.trim() || !rowText.includes("|")) {
                break;
              }
              if (ctx.tableCellCount + colCount > MAX_TABLE_CELLS) {
                break;
              }
              ctx.tableCellCount += colCount;
              const rawCells = splitTableCells(rowText);
              const row: MarkdownInlineNode[][] = [];
              for (let c = 0; c < colCount; c += 1) {
                row.push(parseInlines(rawCells[c] ?? "", ctx, 0));
              }
              rows.push(row);
              i += 1;
            }
            while (i < lines.length) {
              const rowText = lines[i]?.text ?? "";
              if (!rowText.trim() || !rowText.includes("|")) {
                break;
              }
              i += 1;
            }
            ctx.blockCount += 1;
            blocks.push({
              type: "table",
              alignments: tableAlignments,
              headers,
              rows,
              startLine: lineNo,
            });
          }
        } else if (firstMarker) {
          // 7. Ordered / Unordered List + Task Checklists
          const baseIndent = firstMarker.indent;
          const ordered = firstMarker.ordered;
          const start = firstMarker.start;
          const items: MarkdownListItem[] = [];

          while (i < lines.length && items.length < MAX_LIST_ITEMS) {
            const itemEntry = lines[i];
            if (!itemEntry) {
              break;
            }
            const marker = parseListMarker(itemEntry.text);
            if (
              !marker ||
              marker.indent !== baseIndent ||
              marker.ordered !== ordered
            ) {
              break;
            }
            i += 1;

            const subLines: IndexedLine[] = [];
            while (i < lines.length) {
              const subEntry = lines[i];
              if (!subEntry || !subEntry.text.trim()) {
                break;
              }
              let subIndent = 0;
              while (
                subIndent < subEntry.text.length &&
                subEntry.text[subIndent] === " "
              ) {
                subIndent += 1;
              }
              if (subIndent > baseIndent) {
                const stripN = Math.min(baseIndent + 2, subIndent);
                subLines.push({
                  lineNo: subEntry.lineNo,
                  text: subEntry.text.slice(stripN),
                });
                i += 1;
              } else {
                break;
              }
            }

            const itemChildren: MarkdownBlockNode[] = [];
            if (marker.content.length > 0) {
              itemChildren.push({
                type: "paragraph",
                children: parseInlines(marker.content, ctx, 0),
                startLine: itemEntry.lineNo,
              });
            }
            if (subLines.length > 0) {
              if (depth + 1 >= MAX_BLOCK_DEPTH) {
                itemChildren.push({
                  type: "paragraph",
                  children: [
                    {
                      type: "text",
                      value: subLines.map((s) => s.text).join("\n"),
                    },
                  ],
                  startLine: subLines[0]?.lineNo ?? itemEntry.lineNo,
                });
              } else {
                itemChildren.push(...parseBlocks(subLines, ctx, depth + 1));
              }
            }

            items.push({
              checked: marker.checked,
              sourceLine: itemEntry.lineNo,
              children: itemChildren,
            });
          }

          ctx.blockCount += 1;
          blocks.push({
            type: "list",
            ordered,
            start,
            items,
            startLine: lineNo,
          });
        } else {
          // 8. Paragraph
          const paraLines: string[] = [trimmed];
          i += 1;
          while (i < lines.length && !isBlockStarter(lines, i)) {
            const nextText = lines[i]?.text ?? "";
            if (depth === 0 && parseRefLinkDef(nextText) !== null) {
              break;
            }
            paraLines.push(nextText.trim());
            i += 1;
          }
          ctx.blockCount += 1;
          blocks.push({
            type: "paragraph",
            children: parseInlines(paraLines.join("\n"), ctx, 0),
            startLine: lineNo,
          });
        }
      }
    }

    // Fail-safe strict-progress invariant: no branch in parseBlocks may ever spin without advancing `i`.
    if (i <= prevI) {
      i = prevI + 1;
    }
  }

  return blocks;
}

export function parseMarkdownDocument(raw: string): ParsedMarkdownDocument {
  if (
    raw.length > MAX_MARKDOWN_INPUT_CHARS ||
    exceedsLineLimit(raw, MAX_MARKDOWN_LINES)
  ) {
    return createBudgetExceededMarkdownDocument();
  }
  const { frontmatter, bodyLines, bodyStartLine } = parseFrontmatter(raw);
  const indexed: IndexedLine[] = bodyLines.map((text, idx) => ({
    lineNo: bodyStartLine + idx,
    text,
  }));

  const ctx: ParseContext = {
    seenSlugs: new Map(),
    headings: [],
    refLinks: new Map(),
    maxRefKeyLen: 0,
    totalRefDefChars: 0,
    inlineUrlChars: 0,
    tableCellCount: 0,
    blockedExternalCount: 0,
    blockCount: 0,
    inlineNodeCount: 0,
  };

  // Pre-pass: collect reference link definitions outside fenced code blocks,
  // classifying each definition ONCE and enforcing cumulative definition char caps.
  let activeFence: { marker: string; count: number } | null = null;
  for (const entry of indexed) {
    if (activeFence) {
      if (isFenceClose(entry.text, activeFence.marker, activeFence.count)) {
        activeFence = null;
      }
      continue;
    }
    const open = parseFenceOpen(entry.text);
    if (open) {
      activeFence = { marker: open.marker, count: open.count };
      continue;
    }
    if (ctx.refLinks.size < MAX_REF_DEFS) {
      const def = parseRefLinkDef(entry.text);
      if (def && !ctx.refLinks.has(def.key)) {
        const entryChars = def.key.length + def.url.length;
        if (ctx.totalRefDefChars + entryChars <= MAX_TOTAL_REF_DEF_CHARS) {
          ctx.refLinks.set(def.key, {
            rawUrl: def.url,
            classified: classifyMarkdownUrl(def.url),
          });
          ctx.totalRefDefChars += entryChars;
          if (def.key.length > ctx.maxRefKeyLen) {
            ctx.maxRefKeyLen = def.key.length;
          }
        }
      }
    }
  }

  const blocks = parseBlocks(indexed, ctx, 0);
  return {
    frontmatter,
    blocks,
    headings: ctx.headings,
    firstHeadingText: ctx.firstHeadingText,
    blockedExternalCount: ctx.blockedExternalCount,
  };
}

export function extractMarkdownToc(
  doc: ParsedMarkdownDocument,
  maxDepth = 4,
): WikiTocEntry[] {
  return doc.headings.filter((h) => h.depth <= maxDepth);
}

function hasParsedTaskItemAtLine(
  blocks: MarkdownBlockNode[],
  sourceLine: number,
): boolean {
  for (const block of blocks) {
    if (block.type === "list") {
      for (const item of block.items) {
        if (item.checked !== null && item.sourceLine === sourceLine) {
          return true;
        }
        if (hasParsedTaskItemAtLine(item.children, sourceLine)) {
          return true;
        }
      }
    } else if (block.type === "blockquote" || block.type === "callout") {
      if (hasParsedTaskItemAtLine(block.children, sourceLine)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Toggles the task checklist marker `[ ]` <-> `[x]` at exact 0-based `sourceLine`,
 * preserving indentation, optional blockquote prefixes (`> `), list markers (`-`, `*`,
 * `+`, `1.`), trailing text, and original LF/CRLF line endings.
 */
export function toggleTaskCheckboxAtLine(
  rawMarkdown: string,
  sourceLine: number,
): string | null {
  if (
    !Number.isInteger(sourceLine) ||
    sourceLine < 0 ||
    rawMarkdown.length > MAX_MARKDOWN_INPUT_CHARS ||
    exceedsLineLimit(rawMarkdown, MAX_MARKDOWN_LINES)
  ) {
    return null;
  }
  const hasCrlf = rawMarkdown.includes("\r\n");
  const separator = hasCrlf ? "\r\n" : "\n";
  const lines = rawMarkdown.split(/\r?\n/);
  if (sourceLine >= lines.length) {
    return null;
  }
  const line = lines[sourceLine] ?? "";
  // Strictly linear-time regex (no overlapping whitespace quantifiers across repeated groups).
  const match = line.match(
    /^([ \t]*(?:>[ \t]*)*(?:[-*+]|\d{1,9}[.)])[ \t]+\[)([ xX])(\](?:[ \t].*|$))$/,
  );
  if (!match) {
    return null;
  }
  // Verify `sourceLine` is a genuine parsed task item (rejects YAML frontmatter, fenced
  // code blocks, and 4-space/tab indented code blocks).
  const parsed = parseMarkdownDocument(rawMarkdown);
  if (!hasParsedTaskItemAtLine(parsed.blocks, sourceLine)) {
    return null;
  }
  const prefix = match[1] ?? "";
  const state = match[2] ?? " ";
  const suffix = match[3] ?? "]";
  const nextState = state === " " ? "x" : " ";
  lines[sourceLine] = `${prefix}${nextState}${suffix}`;
  return lines.join(separator);
}

interface RenderDomBudget {
  remaining: number;
  truncated: boolean;
}

function consumeDomNode(budget: RenderDomBudget): boolean {
  if (budget.remaining <= 0) {
    budget.truncated = true;
    return false;
  }
  budget.remaining -= 1;
  return true;
}

function renderInlineNodes(
  nodes: MarkdownInlineNode[],
  parent: HTMLElement,
  callbacks: MarkdownRenderCallbacks,
  budget: RenderDomBudget,
): void {
  for (const node of nodes) {
    if (!consumeDomNode(budget)) {
      return;
    }
    switch (node.type) {
      case "text":
        parent.appendChild(document.createTextNode(node.value));
        break;
      case "strong": {
        const strong = document.createElement("strong");
        renderInlineNodes(node.children, strong, callbacks, budget);
        parent.appendChild(strong);
        break;
      }
      case "emphasis": {
        const em = document.createElement("em");
        renderInlineNodes(node.children, em, callbacks, budget);
        parent.appendChild(em);
        break;
      }
      case "strikethrough": {
        const del = document.createElement("del");
        renderInlineNodes(node.children, del, callbacks, budget);
        parent.appendChild(del);
        break;
      }
      case "inline_code": {
        const code = document.createElement("code");
        code.className = "wiki-inline-code";
        code.textContent = node.value;
        parent.appendChild(code);
        break;
      }
      case "line_break":
        parent.appendChild(document.createElement("br"));
        break;
      case "link": {
        if (node.kind === "anchor") {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "wiki-anchor-link";
          btn.setAttribute("data-wiki-anchor-target", node.target);
          renderInlineNodes(node.children, btn, callbacks, budget);
          btn.addEventListener("click", () => {
            callbacks.onAnchorClick?.(node.target);
          });
          parent.appendChild(btn);
        } else if (node.kind === "internal_md") {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "wiki-link-btn";
          btn.setAttribute("data-wiki-link-target", node.target);
          renderInlineNodes(node.children, btn, callbacks, budget);
          btn.addEventListener("click", () => {
            callbacks.onInternalLinkClick?.(node.target, node.fragment);
          });
          parent.appendChild(btn);
        } else {
          const wrap = document.createElement("span");
          wrap.className = "wiki-link-blocked";
          wrap.setAttribute("data-wiki-link-blocked", node.kind);
          const labelSpan = document.createElement("span");
          renderInlineNodes(node.children, labelSpan, callbacks, budget);
          wrap.appendChild(labelSpan);
          const badge = document.createElement("span");
          badge.className = "wiki-blocked-badge";
          badge.textContent =
            node.kind === "blocked_dangerous"
              ? "Unsafe link blocked"
              : "External link disabled";
          wrap.appendChild(badge);
          parent.appendChild(wrap);
        }
        break;
      }
      case "wikilink": {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "wiki-link-btn wiki-wikilink-btn";
        btn.setAttribute("data-wiki-link-target", node.targetPath);
        btn.textContent = node.label;
        btn.addEventListener("click", () => {
          if (!node.targetPath && node.fragment) {
            callbacks.onAnchorClick?.(node.fragment);
          } else {
            callbacks.onWikiLinkClick?.(
              node.targetPath,
              node.label,
              node.fragment,
            );
          }
        });
        parent.appendChild(btn);
        break;
      }
      case "image_blocked": {
        const badge = document.createElement("span");
        badge.className = "wiki-media-blocked";
        badge.setAttribute("data-wiki-media-blocked", "true");
        const altLabel = node.alt ? `: ${node.alt}` : "";
        badge.textContent = `[External image blocked by security policy${altLabel}]`;
        parent.appendChild(badge);
        break;
      }
    }
  }
}

function renderBlockNodes(
  blocks: MarkdownBlockNode[],
  container: HTMLElement,
  callbacks: MarkdownRenderCallbacks,
  budget: RenderDomBudget,
): void {
  for (const block of blocks) {
    if (!consumeDomNode(budget)) {
      return;
    }
    switch (block.type) {
      case "heading": {
        const tag = `h${block.depth}` as "h1" | "h2" | "h3" | "h4" | "h5" | "h6";
        const h = document.createElement(tag);
        h.className = `wiki-heading wiki-heading-${block.depth}`;
        h.id = `wiki-heading-${block.id}`;
        h.setAttribute("data-wiki-heading-id", block.id);
        renderInlineNodes(block.children, h, callbacks, budget);
        container.appendChild(h);
        break;
      }
      case "paragraph": {
        const p = document.createElement("p");
        p.className = "wiki-paragraph";
        renderInlineNodes(block.children, p, callbacks, budget);
        container.appendChild(p);
        break;
      }
      case "code_block": {
        const wrap = document.createElement("div");
        wrap.className = "wiki-code-block";
        if (block.language) {
          const header = document.createElement("div");
          header.className = "wiki-code-header";
          const langSpan = document.createElement("span");
          langSpan.className = "wiki-code-lang";
          langSpan.textContent = block.language;
          header.appendChild(langSpan);
          wrap.appendChild(header);
        }
        const pre = document.createElement("pre");
        pre.className = "wiki-code-pre";
        const code = document.createElement("code");
        code.textContent = block.code;
        pre.appendChild(code);
        wrap.appendChild(pre);
        container.appendChild(wrap);
        break;
      }
      case "blockquote": {
        const bq = document.createElement("blockquote");
        bq.className = "wiki-blockquote";
        renderBlockNodes(block.children, bq, callbacks, budget);
        container.appendChild(bq);
        break;
      }
      case "callout": {
        const aside = document.createElement("aside");
        aside.className = `wiki-callout wiki-callout-${block.variant}`;
        aside.setAttribute("data-wiki-callout", block.variant);
        const header = document.createElement("div");
        header.className = "wiki-callout-title";
        header.textContent = block.title;
        aside.appendChild(header);
        const body = document.createElement("div");
        body.className = "wiki-callout-body";
        renderBlockNodes(block.children, body, callbacks, budget);
        aside.appendChild(body);
        container.appendChild(aside);
        break;
      }
      case "list": {
        const listEl = document.createElement(block.ordered ? "ol" : "ul");
        listEl.className = block.ordered ? "wiki-ol" : "wiki-ul";
        if (block.ordered && block.start !== 1) {
          listEl.setAttribute("start", String(block.start));
        }
        for (const item of block.items) {
          if (!consumeDomNode(budget)) {
            break;
          }
          const li = document.createElement("li");
          if (item.checked !== null) {
            li.className = item.checked
              ? "wiki-task-item wiki-task-item-checked"
              : "wiki-task-item";
            const label = document.createElement("label");
            label.className = "wiki-task-label";
            const cb = document.createElement("input");
            cb.type = "checkbox";
            cb.className = "wiki-task-checkbox";
            cb.checked = item.checked;
            cb.disabled = callbacks.readOnly;
            cb.setAttribute("data-source-line", String(item.sourceLine));
            if (callbacks.readOnly) {
              cb.setAttribute("aria-disabled", "true");
            } else {
              const sourceLine = item.sourceLine;
              cb.addEventListener("change", () => {
                callbacks.onToggleTask?.(sourceLine);
              });
            }
            label.appendChild(cb);
            const contentWrap = document.createElement("span");
            contentWrap.className = "wiki-task-text";
            const firstBlock = item.children[0];
            if (firstBlock && firstBlock.type === "paragraph") {
              renderInlineNodes(
                firstBlock.children,
                contentWrap,
                callbacks,
                budget,
              );
              label.appendChild(contentWrap);
              li.appendChild(label);
              if (item.children.length > 1) {
                renderBlockNodes(item.children.slice(1), li, callbacks, budget);
              }
            } else {
              label.appendChild(contentWrap);
              li.appendChild(label);
              renderBlockNodes(item.children, li, callbacks, budget);
            }
          } else {
            li.className = "wiki-list-item";
            renderBlockNodes(item.children, li, callbacks, budget);
          }
          listEl.appendChild(li);
        }
        container.appendChild(listEl);
        break;
      }
      case "table": {
        const wrap = document.createElement("div");
        wrap.className = "wiki-table-wrap";
        const table = document.createElement("table");
        table.className = "wiki-table";

        const thead = document.createElement("thead");
        const headTr = document.createElement("tr");
        for (let c = 0; c < block.headers.length; c += 1) {
          if (!consumeDomNode(budget)) {
            break;
          }
          const th = document.createElement("th");
          const align = block.alignments[c] ?? null;
          if (align) {
            th.className = `wiki-align-${align}`;
          }
          renderInlineNodes(block.headers[c] ?? [], th, callbacks, budget);
          headTr.appendChild(th);
        }
        thead.appendChild(headTr);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
        for (const row of block.rows) {
          if (!consumeDomNode(budget)) {
            break;
          }
          const tr = document.createElement("tr");
          for (let c = 0; c < block.headers.length; c += 1) {
            if (!consumeDomNode(budget)) {
              break;
            }
            const td = document.createElement("td");
            const align = block.alignments[c] ?? null;
            if (align) {
              td.className = `wiki-align-${align}`;
            }
            renderInlineNodes(row[c] ?? [], td, callbacks, budget);
            tr.appendChild(td);
          }
          tbody.appendChild(tr);
        }
        table.appendChild(tbody);
        wrap.appendChild(table);
        container.appendChild(wrap);
        break;
      }
      case "thematic_break": {
        const hr = document.createElement("hr");
        hr.className = "wiki-hr";
        container.appendChild(hr);
        break;
      }
    }
  }
}

export function renderMarkdownAstToDom(
  doc: ParsedMarkdownDocument,
  callbacks: MarkdownRenderCallbacks,
): HTMLElement {
  const root = document.createElement("div");
  root.className = "wiki-rendered-body";
  const budget: RenderDomBudget = {
    remaining: MAX_RENDERED_DOM_NODES,
    truncated: false,
  };
  renderBlockNodes(doc.blocks, root, callbacks, budget);
  if (budget.truncated) {
    const notice = document.createElement("p");
    notice.className = "wiki-render-truncated-notice";
    notice.textContent =
      "Document preview truncated for browser safety after reaching the maximum rendered node budget.";
    root.appendChild(notice);
  }
  return root;
}
