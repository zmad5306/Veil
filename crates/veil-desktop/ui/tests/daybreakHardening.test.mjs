import test from "node:test";
import assert from "node:assert/strict";

import {
  MAX_MARKDOWN_INPUT_CHARS,
  MAX_MARKDOWN_LINES,
  MAX_REF_URL_CHARS,
  MAX_TABLE_CELLS,
  MAX_TABLE_COLUMNS,
  MAX_TABLE_ROWS,
  MAX_TOC_HEADINGS,
  MAX_TOTAL_INLINE_URL_CHARS,
  exceedsByteLineLimit,
  exceedsLineLimit,
  parseFrontmatter,
  parseMarkdownDocument,
  renderMarkdownAstToDom,
  toggleTaskCheckboxAtLine,
} from "../src/markdownParser.ts";
import { MarkdownWikiController } from "../src/markdownWiki.ts";
import {
  MAX_PDF_EMBEDDED_IMAGE_PIXELS,
  MAX_PDF_PAGES,
  MAX_VIEWER_CANVAS_PIXELS,
  MAX_VIEWER_CANVAS_SIDE_PX,
  SecureViewerController,
  clampViewerCanvasDimensions,
  computeBoundedPdfRenderPlan,
} from "../src/viewerPanel.ts";

class MockClassList {
  constructor() {
    this._set = new Set();
  }
  add(...names) {
    for (const n of names) {
      for (const part of String(n).split(/\s+/).filter(Boolean)) {
        this._set.add(part);
      }
    }
  }
  remove(...names) {
    for (const n of names) {
      this._set.delete(n);
    }
  }
  contains(name) {
    return this._set.has(name);
  }
  toggle(name, force) {
    if (force === undefined) {
      if (this._set.has(name)) {
        this._set.delete(name);
        return false;
      }
      this._set.add(name);
      return true;
    }
    if (force) {
      this._set.add(name);
      return true;
    }
    this._set.delete(name);
    return false;
  }
  syncFromString(str) {
    this._set.clear();
    this.add(str);
  }
  toString() {
    return Array.from(this._set).join(" ");
  }
}

class SimpleMockNode {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.nodeType = tag === "#text" ? 3 : 1;
    this.classList = new MockClassList();
    this.id = "";
    this._textContent = "";
    this.children = [];
    this.childNodes = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this.type = "";
    this.value = "";
    this.checked = false;
    this.disabled = false;
    this.width = 0;
    this.height = 0;
    this.parentNode = null;
  }
  get className() {
    return this.classList.toString();
  }
  set className(val) {
    this.classList.syncFromString(val);
  }
  get textContent() {
    if (this.children.length === 0) {
      return this._textContent;
    }
    return this.children.map((c) => c.textContent).join("");
  }
  set textContent(val) {
    this._textContent = String(val ?? "");
    this.children = [];
    this.childNodes = [];
  }
  get lastElementChild() {
    return this.children.length > 0
      ? this.children[this.children.length - 1]
      : null;
  }
  appendChild(child) {
    child.parentNode = this;
    this.childNodes.push(child);
    if (child.nodeType === 1 || child.tagName === "#TEXT") {
      this.children.push(child);
    }
    return child;
  }
  replaceChildren(...nodes) {
    this.children = [];
    this.childNodes = [];
    for (const n of nodes) {
      this.appendChild(n);
    }
  }
  replaceChild(newChild, oldChild) {
    newChild.parentNode = this;
    const idx = this.children.indexOf(oldChild);
    if (idx >= 0) {
      this.children[idx] = newChild;
    } else {
      this.children.push(newChild);
    }
    const cIdx = this.childNodes.indexOf(oldChild);
    if (cIdx >= 0) {
      this.childNodes[cIdx] = newChild;
    } else {
      this.childNodes.push(newChild);
    }
    oldChild.parentNode = null;
    return oldChild;
  }
  setAttribute(name, value) {
    this.attributes.set(String(name), String(value));
    if (name === "id") {
      this.id = String(value);
    }
  }
  getAttribute(name) {
    return this.attributes.get(String(name)) ?? null;
  }
  removeAttribute(name) {
    this.attributes.delete(String(name));
  }
  contains(node) {
    if (node === this) return true;
    return this.children.some((c) => c.contains(node));
  }
  addEventListener(type, fn) {
    let list = this.listeners.get(type);
    if (!list) {
      list = [];
      this.listeners.set(type, list);
    }
    list.push(fn);
  }
  removeEventListener(type, fn) {
    const list = this.listeners.get(type);
    if (!list) return;
    const idx = list.indexOf(fn);
    if (idx >= 0) list.splice(idx, 1);
  }
  getContext(type) {
    if (type === "2d") {
      return {
        clearRect() {},
        fillRect() {},
        drawImage() {},
        save() {},
        restore() {},
      };
    }
    return null;
  }
}

async function withMockBrowserEnv(fn) {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const docListeners = new Map();
  const winListeners = new Map();
  const mockDoc = {
    createElement(tag) {
      return new SimpleMockNode(tag);
    },
    createTextNode(text) {
      const n = new SimpleMockNode("#text");
      n.textContent = text;
      return n;
    },
    addEventListener(type, fn) {
      docListeners.set(type, fn);
    },
    removeEventListener(type) {
      docListeners.delete(type);
    },
  };
  const mockWin = {
    devicePixelRatio: 1,
    print() {},
    addEventListener(type, fn) {
      winListeners.set(type, fn);
    },
    removeEventListener(type) {
      winListeners.delete(type);
    },
  };
  globalThis.document = mockDoc;
  globalThis.window = mockWin;
  try {
    return await fn(mockDoc, mockWin);
  } finally {
    if (prevDoc === undefined) {
      delete globalThis.document;
    } else {
      globalThis.document = prevDoc;
    }
    if (prevWin === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = prevWin;
    }
  }
}

function countTreeNodes(node) {
  let count = 1;
  for (const child of node.children ?? []) {
    count += countTreeNodes(child);
  }
  return count;
}

test("markdownParser bounds inline AST nodes, table rows, TOC headings, and DOM render node budget", async () => {
  // 1. Massive inline emphasis burst degrades cleanly to text once inline budget is reached.
  const inlineBomb = "*a* ".repeat(70000);
  const parsed = parseMarkdownDocument(inlineBomb);
  assert.ok(parsed.blocks.length >= 1);

  // 2. Massive GFM table (> MAX_TABLE_ROWS) caps cleanly at MAX_TABLE_ROWS.
  const rows = [];
  for (let i = 0; i < MAX_TABLE_ROWS + 100; i += 1) {
    rows.push(`| r${i} | v${i} |`);
  }
  const tableMd = `| H1 | H2 |\n| --- | --- |\n${rows.join("\n")}\n`;
  const parsedTable = parseMarkdownDocument(tableMd);
  assert.equal(parsedTable.blocks[0]?.type, "table");
  assert.equal(parsedTable.blocks[0]?.rows.length, MAX_TABLE_ROWS);

  // 3. TOC headings are strictly capped at MAX_TOC_HEADINGS.
  const headingLines = [];
  for (let i = 0; i < MAX_TOC_HEADINGS + 200; i += 1) {
    headingLines.push(`# Heading ${i}`);
  }
  const parsedHeadings = parseMarkdownDocument(headingLines.join("\n"));
  assert.equal(parsedHeadings.headings.length, MAX_TOC_HEADINGS);

  // 4. DOM renderer enforces MAX_RENDERED_DOM_NODES cap and emits truncation notice.
  const massiveAst = {
    frontmatter: null,
    headings: [],
    blockedExternalCount: 0,
    blocks: Array.from({ length: 60000 }, (_, i) => ({
      type: "paragraph",
      startLine: i,
      children: [{ type: "text", value: "x" }],
    })),
  };
  const rendered = await withMockBrowserEnv(() =>
    renderMarkdownAstToDom(massiveAst, { readOnly: true }),
  );
  const totalDomNodes = countTreeNodes(rendered);
  assert.ok(
    totalDomNodes <= 55000,
    `expected bounded DOM node count, got ${totalDomNodes}`,
  );
  const lastChild = rendered.children[rendered.children.length - 1];
  assert.equal(lastChild?.className, "wiki-render-truncated-notice");
});

test("markdownParser defeats 1 MB pre-split newline bomb in parseMarkdownDocument, parseFrontmatter, and toggleTaskCheckboxAtLine", () => {
  const newlineBomb = "\n".repeat(1_000_000);
  assert.equal(exceedsLineLimit(newlineBomb, MAX_MARKDOWN_LINES), true);

  const t0 = performance.now();
  const fm = parseFrontmatter(newlineBomb);
  const doc = parseMarkdownDocument(newlineBomb);
  const toggled = toggleTaskCheckboxAtLine(newlineBomb, 0);
  const elapsedMs = performance.now() - t0;

  assert.equal(fm.frontmatter, null);
  assert.equal(fm.bodyLines.length, 0);
  assert.equal(doc.blocks.length, 1);
  assert.equal(doc.blocks[0]?.type, "paragraph");
  assert.equal(toggled, null);
  assert.ok(
    elapsedMs < 250,
    `expected fast pre-split newline bomb guard, took ${elapsedMs.toFixed(1)} ms`,
  );
});

test("markdownParser defeats 61 KB %25 ref-link URL amplification bomb via length cap, cached classification, and inline URL budget", () => {
  // 1. Oversized 61 KB ref-link destination is rejected outright (> MAX_REF_URL_CHARS).
  const oversizedBomb = `[a]: https://example.com/${"%25".repeat(20_000)}\n\n${"[a][a] ".repeat(500)}`;
  const t0 = performance.now();
  const parsedOversized = parseMarkdownDocument(oversizedBomb);
  const oversizedMs = performance.now() - t0;
  assert.equal(parsedOversized.blockedExternalCount, 0);
  assert.ok(
    oversizedMs < 250,
    `oversized ref-link bomb took ${oversizedMs.toFixed(1)} ms`,
  );

  // 2. Max-size percent-encoded ref-link repeated 2,000x uses cached classification and stays within MAX_TOTAL_INLINE_URL_CHARS.
  const maxUrl = `https://example.com/${"%25".repeat(650)}`;
  assert.ok(maxUrl.length <= MAX_REF_URL_CHARS);
  const cachedBomb = `[a]: ${maxUrl}\n\n${"[a][a] ".repeat(2_000)}`;
  const t1 = performance.now();
  const parsedCached = parseMarkdownDocument(cachedBomb);
  const cachedMs = performance.now() - t1;
  assert.equal(parsedCached.blockedExternalCount, 2_000);
  assert.ok(
    cachedMs < 250,
    `cached ref-link classification took ${cachedMs.toFixed(1)} ms`,
  );

  let totalEmittedUrlChars = 0;
  for (const block of parsedCached.blocks) {
    if (block.type === "paragraph") {
      for (const node of block.children) {
        if (node.type === "link") {
          totalEmittedUrlChars += node.rawUrl.length + node.target.length;
        }
      }
    }
  }
  assert.ok(
    totalEmittedUrlChars <= MAX_TOTAL_INLINE_URL_CHARS,
    `expected emitted URL chars <= ${MAX_TOTAL_INLINE_URL_CHARS}, got ${totalEmittedUrlChars}`,
  );
});

test("markdownParser caps 10-table x 64-col x 4096-row GFM table cell bomb at cumulative MAX_TABLE_CELLS", () => {
  const headerCols = Array.from({ length: MAX_TABLE_COLUMNS }, (_, c) => `H${c}`).join("|");
  const sepCols = Array.from({ length: MAX_TABLE_COLUMNS }, () => "---").join("|");
  const tableHeader = `|${headerCols}|\n|${sepCols}|\n`;
  const rowChunk = "|x|\n".repeat(4096);
  const tenTableBomb = Array.from(
    { length: 10 },
    () => `${tableHeader}${rowChunk}\n`,
  ).join("");

  const t0 = performance.now();
  const parsed = parseMarkdownDocument(tenTableBomb);
  const elapsedMs = performance.now() - t0;

  let totalCells = 0;
  for (const block of parsed.blocks) {
    if (block.type === "table") {
      totalCells += block.headers.length;
      for (const row of block.rows) {
        totalCells += row.length;
      }
    }
  }
  assert.ok(totalCells > 0);
  assert.ok(
    totalCells <= MAX_TABLE_CELLS,
    `expected cumulative table cells <= ${MAX_TABLE_CELLS}, got ${totalCells}`,
  );
  assert.ok(
    elapsedMs < 500,
    `10-table GFM cell bomb took too long: ${elapsedMs.toFixed(1)} ms`,
  );
});

test("markdownWiki openViewOnlyDocument guards over-budget byte and line payloads before TextDecoder and zeroizes rawBytes", async () => {
  await withMockBrowserEnv(async () => {
    const lineBombBytes = new Uint8Array(MAX_MARKDOWN_LINES + 50);
    lineBombBytes.fill(0x0a);
    assert.equal(exceedsByteLineLimit(lineBombBytes, MAX_MARKDOWN_LINES), true);

    const byteBombBytes = new Uint8Array(MAX_MARKDOWN_INPUT_CHARS + 64);
    byteBombBytes.fill(0x41);

    for (const payload of [lineBombBytes, byteBombBytes]) {
      const controller = new MarkdownWikiController({
        ipc: {
          openViewOnlyDescriptor: async () => ({
            document_session_id: "doc-bomb",
            workspace_id: "ws-1",
            virtual_path: "/Bomb.md",
            original_filename: "Bomb.md",
            mime_hint: "text/markdown",
            format: "markdown",
            byte_len: payload.byteLength,
            dlp_policy: {
              allow_copy: false,
              allow_print: false,
              allow_save: false,
              devtools_disabled: true,
            },
          }),
          fetchViewOnlyPayload: async () => payload,
          closeViewOnlyDocument: async () => ({
            document_session_id: "doc-bomb",
            purged: true,
          }),
        },
      });

      const descriptor = await controller.openViewOnlyDocument(
        "doc-bomb",
        "sess-1",
        null,
      );
      assert.ok(descriptor);
      assert.equal(
        payload.every((b) => b === 0),
        true,
        "over-budget rawBytes must still be zeroized",
      );
      const renderedText = controller.getElement().textContent;
      assert.ok(
        renderedText.includes("safe Markdown rendering budget"),
        `expected budget notice in rendered wiki DOM, got: ${renderedText}`,
      );
      controller.purgeLocalOnly("test_cleanup", false);
    }
  });
});

test("viewerPanel enforces PDF maxImageSize, numPages cap, and 1,000,000x1,000,000 MediaBox pixel invariant", async () => {
  // 1. Pure math invariants including extreme 1,000,000 x 1,000,000 PDF MediaBox
  const normal = clampViewerCanvasDimensions(1200, 800);
  assert.equal(normal.width, 1200);
  assert.equal(normal.height, 800);
  assert.equal(normal.scaleFactor, 1.0);

  const millionPlan = computeBoundedPdfRenderPlan(1_000_000, 1_000_000, 1.0);
  assert.ok(millionPlan.scale < 0.01);
  assert.ok(millionPlan.width <= MAX_VIEWER_CANVAS_SIDE_PX);
  assert.ok(millionPlan.height <= MAX_VIEWER_CANVAS_SIDE_PX);
  assert.ok(millionPlan.width * millionPlan.height <= MAX_VIEWER_CANVAS_PIXELS);

  const wide = clampViewerCanvasDimensions(20000, 100);
  assert.equal(wide.width, MAX_VIEWER_CANVAS_SIDE_PX);
  assert.ok(wide.height >= 1 && wide.height <= 100);
  assert.ok(wide.width * wide.height <= MAX_VIEWER_CANVAS_PIXELS);

  const invalid = clampViewerCanvasDimensions(0, Number.NaN);
  assert.equal(invalid.width, 1);
  assert.equal(invalid.height, 1);

  // 2. End-to-end SecureViewerController PDF open verifies maxImageSize & 1,000,000x1,000,000 MediaBox canvas clamp
  await withMockBrowserEnv(async () => {
    let capturedGetDocParams = null;
    let renderedViewport = null;

    const controller = new SecureViewerController(
      {},
      {
        openViewOnlyDescriptor: async () => ({
          document_session_id: "pdf-huge-box",
          workspace_id: "ws-1",
          virtual_path: "/HugeBox.pdf",
          original_filename: "HugeBox.pdf",
          mime_hint: "application/pdf",
          format: "pdf",
          byte_len: 16,
          dlp_policy: {
            allow_copy: false,
            allow_print: false,
            allow_save: false,
            devtools_disabled: true,
          },
        }),
        fetchViewOnlyPayload: async () => new Uint8Array([0x25, 0x50, 0x44, 0x46]),
        closeViewOnlyDocument: async () => ({
          document_session_id: "pdf-huge-box",
          purged: true,
        }),
        pdfGetDocument: (params) => {
          capturedGetDocParams = params;
          return {
            promise: Promise.resolve({
              numPages: 1,
              destroy: async () => {},
              getPage: async () => ({
                getViewport: ({ scale }) => ({
                  width: 1_000_000 * scale,
                  height: 1_000_000 * scale,
                  scale,
                }),
                render: ({ viewport }) => {
                  renderedViewport = viewport;
                  return { promise: Promise.resolve(), cancel() {} };
                },
              }),
            }),
            destroy: async () => {},
          };
        },
      },
    );

    await controller.openDocument("pdf-huge-box", "sess-1");
    assert.equal(
      capturedGetDocParams?.maxImageSize,
      MAX_PDF_EMBEDDED_IMAGE_PIXELS,
      "pdfjsLib.getDocument must receive maxImageSize cap",
    );
    assert.ok(renderedViewport);
    assert.ok(renderedViewport.width <= MAX_VIEWER_CANVAS_SIDE_PX);
    assert.ok(renderedViewport.height <= MAX_VIEWER_CANVAS_SIDE_PX);
    assert.ok(
      Math.floor(renderedViewport.width) * Math.floor(renderedViewport.height) <=
        MAX_VIEWER_CANVAS_PIXELS,
    );
    const pdfCanvas = controller.pdfCanvasEl;
    assert.ok(pdfCanvas.width <= MAX_VIEWER_CANVAS_SIDE_PX);
    assert.ok(pdfCanvas.height <= MAX_VIEWER_CANVAS_SIDE_PX);
    assert.ok(pdfCanvas.width * pdfCanvas.height <= MAX_VIEWER_CANVAS_PIXELS);
    controller.dispose();

    // 3. numPages > MAX_PDF_PAGES is rejected cleanly and calls doc.destroy().
    let destroyedExcessPagesDoc = false;
    let reportedError = "";
    const overPagesController = new SecureViewerController(
      {
        onError: (msg) => {
          reportedError = msg;
        },
      },
      {
        openViewOnlyDescriptor: async () => ({
          document_session_id: "pdf-many-pages",
          workspace_id: "ws-1",
          virtual_path: "/ManyPages.pdf",
          original_filename: "ManyPages.pdf",
          mime_hint: "application/pdf",
          format: "pdf",
          byte_len: 16,
          dlp_policy: {
            allow_copy: false,
            allow_print: false,
            allow_save: false,
            devtools_disabled: true,
          },
        }),
        fetchViewOnlyPayload: async () => new Uint8Array([0x25, 0x50, 0x44, 0x46]),
        closeViewOnlyDocument: async () => ({
          document_session_id: "pdf-many-pages",
          purged: true,
        }),
        pdfGetDocument: () => ({
          promise: Promise.resolve({
            numPages: MAX_PDF_PAGES + 1,
            destroy: async () => {
              destroyedExcessPagesDoc = true;
            },
            getPage: async () => {
              throw new Error("should never fetch page when numPages exceeds cap");
            },
          }),
          destroy: async () => {},
        }),
      },
    );

    await assert.rejects(
      () => overPagesController.openDocument("pdf-many-pages", "sess-1"),
      new RegExp(String(MAX_PDF_PAGES)),
    );
    assert.equal(destroyedExcessPagesDoc, true);
    overPagesController.dispose();
  });
});
