import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  classifyMarkdownUrl,
  extractMarkdownToc,
  parseFrontmatter,
  parseMarkdownDocument,
  renderMarkdownAstToDom,
  toggleTaskCheckboxAtLine,
} from "../src/markdownParser.ts";
import {
  buildBreadcrumbs,
  buildCollectivesWikiTree,
  computeNewPagePlan,
  computeNewSubpagePlan,
  getSubpagesForPage,
  isMarkdownFilename,
  isSupportedMarkdownDocument,
  resolveWikiLink,
} from "../src/markdownWikiTree.ts";
import { MarkdownWikiController } from "../src/markdownWiki.ts";
import {
  applyDisplayProtectionPolicySnapshot,
  DesktopWatermarkCoordinator,
} from "../src/desktopSecurityGuards.ts";
import { isEditableDocumentFilename } from "../src/editorIpc.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_SRC_DIR = path.resolve(__dirname, "../src");
const DESKTOP_ROOT = path.resolve(__dirname, "../..");

// ---------------------------------------------------------------------------
// Minimal Mock DOM (zero external jsdom dependency, matching repo test suites)
// ---------------------------------------------------------------------------

class MockClassList {
  constructor(owner) {
    this.owner = owner;
    this.set = new Set();
  }
  syncFromString(cls) {
    this.set.clear();
    for (const part of String(cls || "").split(/\s+/)) {
      if (part) this.set.add(part);
    }
  }
  toString() {
    return Array.from(this.set).join(" ");
  }
  add(...tokens) {
    for (const t of tokens) this.set.add(t);
  }
  remove(...tokens) {
    for (const t of tokens) this.set.delete(t);
  }
  contains(token) {
    return this.set.has(token);
  }
}

class MockNode {
  constructor(nodeType, text = "") {
    this.nodeType = nodeType;
    this._text = text;
    this.parentNode = null;
    this.childNodes = [];
  }
  get textContent() {
    if (this.nodeType === 3) return this._text;
    return this.childNodes.map((c) => c.textContent).join("");
  }
  set textContent(v) {
    const str = String(v ?? "");
    if (this.nodeType === 3) {
      this._text = str;
      return;
    }
    this.childNodes = [];
    if (str.length > 0) {
      const tn = new MockNode(3, str);
      tn.parentNode = this;
      this.childNodes.push(tn);
    }
  }
}

class MockElement extends MockNode {
  constructor(tag) {
    super(1, "");
    this.tagName = String(tag).toUpperCase();
    this.attributes = new Map();
    this.listeners = new Map();
    this.classList = new MockClassList(this);
    this.id = "";
    this.type = "";
    this.name = "";
    this.value = "";
    this.placeholder = "";
    this.autocomplete = "";
    this.title = "";
    this.disabled = false;
    this.checked = false;
    this.spellcheck = false;
    this.selectionStart = 0;
    this.selectionEnd = 0;
    this.scrolledIntoView = false;
  }
  get className() {
    return this.classList.toString();
  }
  set className(val) {
    this.classList.syncFromString(val);
  }
  get children() {
    return this.childNodes.filter((n) => n.nodeType === 1);
  }
  get lastElementChild() {
    const ch = this.children;
    return ch.length > 0 ? ch[ch.length - 1] : null;
  }
  appendChild(child) {
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  replaceChildren(...nodes) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    for (const n of nodes) this.appendChild(n);
  }
  setAttribute(k, v) {
    this.attributes.set(String(k), String(v));
    if (k === "id") this.id = String(v);
  }
  getAttribute(k) {
    return this.attributes.get(String(k)) ?? null;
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
  dispatchEvent(evt) {
    const list = [...(this.listeners.get(evt.type) ?? [])];
    for (const fn of list) fn(evt);
  }
  click() {
    this.dispatchEvent({ type: "click", preventDefault() {}, stopPropagation() {} });
  }
  scrollIntoView() {
    this.scrolledIntoView = true;
  }
}

function findAll(root, predicate) {
  const out = [];
  const walk = (node) => {
    if (node.nodeType === 1) {
      if (predicate(node)) out.push(node);
      for (const c of node.childNodes) walk(c);
    }
  };
  walk(root);
  return out;
}

function withMockDom(fn) {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const docListeners = new Map();
  const winListeners = new Map();
  const rootElements = [];

  const mockDoc = {
    createElement(tag) {
      const el = new MockElement(tag);
      rootElements.push(el);
      return el;
    },
    createTextNode(text) {
      return new MockNode(3, text);
    },
    getElementById(id) {
      for (const el of rootElements) {
        if (el.id === id) return el;
      }
      return null;
    },
    addEventListener(type, fn) {
      const list = docListeners.get(type) ?? [];
      list.push(fn);
      docListeners.set(type, list);
    },
    removeEventListener(type, fn) {
      const list = docListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    dispatchEvent(evt) {
      for (const fn of [...(docListeners.get(evt.type) ?? [])]) fn(evt);
    },
  };

  const mockWin = {
    print() {},
    addEventListener(type, fn) {
      const list = winListeners.get(type) ?? [];
      list.push(fn);
      winListeners.set(type, list);
    },
    removeEventListener(type, fn) {
      const list = winListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    dispatchEvent(evt) {
      for (const fn of [...(winListeners.get(evt.type) ?? [])]) fn(evt);
    },
  };

  globalThis.document = mockDoc;
  globalThis.window = mockWin;
  const cleanup = () => {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  };
  try {
    const res = fn(mockDoc, mockWin);
    if (res && typeof res.then === "function") {
      return res.finally(cleanup);
    }
    cleanup();
    return res;
  } catch (err) {
    cleanup();
    throw err;
  }
}

function makeSampleWorkspaceTree(accessMode = "editable") {
  const perm = accessMode === "editable" ? "edit" : "view_only";
  const reason =
    accessMode === "editable" ? "capability_editable" : "capability_view_only";
  const mkEntry = (virtual_path, resource_id, mime_hint = "text/markdown") => {
    const name = virtual_path.split("/").pop();
    const parts = virtual_path.split("/").slice(0, -1);
    const folder_path = parts.length <= 1 ? "/" : parts.join("/");
    return {
      name,
      folder_path,
      virtual_path,
      resource_id,
      opaque_blob_id: `blob_${resource_id}`,
      size_bytes: 256,
      mime_hint,
      effective_permission: perm,
      permission_reason: reason,
      hydration: "hydrated",
      sync_status: "synced",
      conflict_blobs: [],
    };
  };
  return {
    workspace_id: "ws_collectives_test",
    display_name: "Security Collective",
    manifest_revision: 5,
    manifest_blob_id: "blob_manifest",
    access_mode: accessMode,
    total_files: 8,
    total_folders: 3,
    editable_file_count: accessMode === "editable" ? 7 : 0,
    view_only_file_count: accessMode === "editable" ? 1 : 8,
    conflict_file_count: 0,
    nodes: [],
    entries: [
      mkEntry("/Readme.md", "res_root"),
      mkEntry("/Engineering/README.md", "res_eng"),
      mkEntry("/Engineering/Setup.md", "res_setup"),
      mkEntry("/Engineering/Runbooks/index.md", "res_runbooks"),
      mkEntry("/Engineering/Runbooks/Incident.markdown", "res_incident"),
      mkEntry("/VirtualFolder/Notes.md", "res_notes"),
      mkEntry("/Guide.md", "res_guide"),
      mkEntry("/Engineering/Diagram.pdf", "res_pdf", "application/pdf"),
    ],
    unindexed_blobs: [],
    sync_snapshot: {
      watching: true,
      state: "synced",
      last_sequence: 1,
      blob_states: {},
      active_conflicts: {},
    },
    purged_previous_document_sessions: 0,
  };
}

// ---------------------------------------------------------------------------
// 1. Zero-XSS, Raw HTML Neutralization, and URL Scheme Lockdown
// ---------------------------------------------------------------------------

test("Zero-XSS Markdown renderer neutralizes raw HTML, dangerous schemes, external links, and images", () => {
  withMockDom(() => {
    const evilMd = [
      "---",
      'title: "<img src=x onerror=alert(1)>"',
      'emoji: "<script>x</script>"',
      'tags: ["<svg/onload=1>", "sec"]',
      "__proto__: polluted",
      "constructor: bad",
      "---",
      "",
      "<script>alert(1)</script>",
      "<img src=x onerror=alert(1)>",
      "<svg/onload=alert(1)>",
      '<iframe src="javascript:alert(1)"></iframe>',
      "<style>body{display:none}</style>",
      "",
      "[js1](javascript:alert(1))",
      "[js2](JaVa\tScRiPt:alert(1))",
      "[js3](&#106;avascript:alert(1))",
      "[js4](%6aavascript:alert(1))",
      "[data](data:text/html,<script>alert(1)</script>)",
      "[file](file:///etc/passwd)",
      "[ext](https://evil.example/doc.md)",
      "[proto](//evil.example/phish)",
      "[ref][r1]",
      "<https://evil.example/auto>",
      "![tracker](https://evil.example/pixel.png)",
      "![svg](data:image/svg+xml,<svg onload=1>)",
      "",
      "[r1]: javascript:alert(1)",
    ].join("\n");

    const parsed = parseMarkdownDocument(evilMd);
    assert.equal(({}).polluted, undefined, "prototype pollution must be impossible");
    assert.ok(parsed.blockedExternalCount >= 11);

    const dom = renderMarkdownAstToDom(parsed, { readOnly: true });

    // ZERO forbidden HTML elements in rendered DOM!
    const forbiddenTags = new Set([
      "SCRIPT",
      "IFRAME",
      "IMG",
      "SVG",
      "STYLE",
      "OBJECT",
      "EMBED",
      "A",
    ]);
    const badNodes = findAll(dom, (n) => forbiddenTags.has(n.tagName));
    assert.deepEqual(
      badNodes.map((n) => n.tagName),
      [],
      "rendered Markdown DOM must never contain script/iframe/img/svg/style/a tags",
    );

    // Raw HTML stayed strictly literal text
    assert.ok(dom.textContent.includes("<script>alert(1)</script>"));
    assert.ok(dom.textContent.includes("<img src=x onerror=alert(1)>"));

    // Blocked links and media badges are present
    const blockedLinks = findAll(dom, (n) =>
      n.classList.contains("wiki-link-blocked"),
    );
    assert.ok(blockedLinks.length >= 9);
    const blockedMedia = findAll(dom, (n) =>
      n.classList.contains("wiki-media-blocked"),
    );
    assert.equal(blockedMedia.length, 2);

    // Direct URL classifier checks
    for (const bad of [
      "javascript:alert(1)",
      "JaVa\tScRiPt:alert(1)",
      "&#106;avascript:alert(1)",
      "%6aavascript:alert(1)",
      "data:text/html,hi",
      "file:///etc/passwd",
      "vbscript:msgbox(1)",
    ]) {
      assert.equal(
        classifyMarkdownUrl(bad).kind,
        "blocked_dangerous",
        `expected ${bad} to be blocked_dangerous`,
      );
    }
    assert.equal(
      classifyMarkdownUrl("https://example.com/page.md").kind,
      "blocked_external",
    );
    assert.equal(classifyMarkdownUrl("//example.com/x").kind, "blocked_external");
  });
});

// ---------------------------------------------------------------------------
// 2. Full GFM, Callouts, Tables, Code Blocks, Frontmatter, and Live TOC
// ---------------------------------------------------------------------------

test("Parses & renders GFM tables, all 5 callouts, fenced+indented code, frontmatter, and H1-H4 TOC", () => {
  withMockDom(() => {
    const md = [
      "---",
      'title: "Architecture Guide"',
      'emoji: "📘"',
      "tags:",
      "  - architecture",
      "  - zero-knowledge",
      "---",
      "# Overview",
      "## Setup",
      "## Setup",
      "### Details",
      "#### Deep",
      "##### ExcludedFromToc",
      "",
      "**Bold** *Italic* ~~Strike~~ `inline`",
      "",
      "> [!NOTE]",
      "> Note body",
      "",
      "> [!TIP]",
      "> Tip body",
      "",
      "> [!IMPORTANT]",
      "> Important body",
      "",
      "> [!WARNING]",
      "> Warning body",
      "",
      "> [!CAUTION]",
      "> Caution body",
      "",
      "| Col L | Col C | Col R |",
      "| :--- | :---: | ---: |",
      "| A | B | C |",
      "",
      '```ts"><img onerror=1>',
      "const x = 1;",
      "```",
      "",
      "    indented code line",
      "",
      "---",
    ].join("\n");

    const parsed = parseMarkdownDocument(md);
    assert.equal(parsed.frontmatter?.title, "Architecture Guide");
    assert.equal(parsed.frontmatter?.emoji, "📘");
    assert.deepEqual(parsed.frontmatter?.tags, [
      "architecture",
      "zero-knowledge",
    ]);

    const toc = extractMarkdownToc(parsed, 4);
    assert.equal(toc.length, 5);
    assert.deepEqual(
      toc.map((t) => t.id),
      ["overview", "setup", "setup-1", "details", "deep"],
    );

    const dom = renderMarkdownAstToDom(parsed, { readOnly: false });

    // Headings prefixed with `wiki-heading-` to avoid shell ID collisions
    const headings = findAll(dom, (n) => /^H[1-6]$/.test(n.tagName));
    assert.equal(headings[1].id, "wiki-heading-setup");
    assert.equal(headings[2].id, "wiki-heading-setup-1");

    // All 5 callout variants rendered
    const callouts = findAll(dom, (n) => n.getAttribute("data-wiki-callout") !== null);
    assert.deepEqual(
      callouts.map((c) => c.getAttribute("data-wiki-callout")),
      ["note", "tip", "important", "warning", "caution"],
    );

    // Table alignment via CSS classes (ZERO inline style attributes!)
    const ths = findAll(dom, (n) => n.tagName === "TH");
    assert.equal(ths[0].className, "wiki-align-left");
    assert.equal(ths[1].className, "wiki-align-center");
    assert.equal(ths[2].className, "wiki-align-right");
    assert.equal(
      findAll(dom, (n) => n.getAttribute("style") !== null).length,
      0,
    );

    // Code language sanitized (no `"` or `<img`)
    const langs = findAll(dom, (n) => n.classList.contains("wiki-code-lang"));
    assert.equal(langs.length, 1);
    assert.equal(langs[0].textContent, "ts");
  });
});

// ---------------------------------------------------------------------------
// 3. Interactive Task Checklists (Exact sourceLine Immune to Code Blocks & CRLF)
// ---------------------------------------------------------------------------

test("Task checklist sourceLine mapping is immune to frontmatter, code blocks, duplicates, and preserves CRLF", () => {
  withMockDom(() => {
    const raw = [
      "---",
      "title: Checklist",
      "---",
      "```md",
      "- [ ] fake task inside code fence",
      "```",
      "- [ ] Review",
      "- [ ] Review",
      "> - [X] Quoted task",
    ].join("\r\n");

    const parsed = parseMarkdownDocument(raw);
    const toggledLines = [];
    const dom = renderMarkdownAstToDom(parsed, {
      readOnly: false,
      onToggleTask: (line) => toggledLines.push(line),
    });

    const checkboxes = findAll(
      dom,
      (n) => n.tagName === "INPUT" && n.type === "checkbox",
    );
    // Fake task inside fenced code block MUST NOT render as checkbox!
    assert.equal(checkboxes.length, 3);
    assert.deepEqual(
      checkboxes.map((cb) => Number(cb.getAttribute("data-source-line"))),
      [6, 7, 8],
    );
    assert.equal(checkboxes[0].checked, false);
    assert.equal(checkboxes[2].checked, true);

    // Toggling the SECOND duplicate line (#7) must leave line #6 untouched & preserve CRLF!
    const afterSecond = toggleTaskCheckboxAtLine(raw, 7);
    assert.ok(afterSecond !== null);
    assert.ok(afterSecond.includes("\r\n"));
    const lines = afterSecond.split("\r\n");
    assert.equal(lines[6], "- [ ] Review");
    assert.equal(lines[7], "- [x] Review");

    // Toggling quoted `[X]` task on line 8 preserves `> - ` prefix!
    const afterQuoted = toggleTaskCheckboxAtLine(afterSecond, 8);
    assert.equal(afterQuoted.split("\r\n")[8], "> - [ ] Quoted task");

    // ViewOnly mode renders disabled checkboxes with zero change listeners.
    const roDom = renderMarkdownAstToDom(parsed, { readOnly: true });
    const roCheckboxes = findAll(
      roDom,
      (n) => n.tagName === "INPUT" && n.type === "checkbox",
    );
    for (const cb of roCheckboxes) {
      assert.equal(cb.disabled, true);
      assert.equal(cb.getAttribute("aria-disabled"), "true");
    }
  });
});

// ---------------------------------------------------------------------------
// 4. Collectives Tree, Breadcrumbs, Subpages, Link Resolution & Promotion Plan
// ---------------------------------------------------------------------------

test("Collectives tree, breadcrumbs, subpages, link resolution, traversal blocking, and promotion plan", () => {
  assert.equal(isMarkdownFilename("/Docs/Guide.md"), true);
  assert.equal(isMarkdownFilename("/Docs/Guide.markdown"), true);
  assert.equal(isMarkdownFilename("/.md"), false);
  assert.equal(isMarkdownFilename("/..markdown"), false);
  assert.equal(isEditableDocumentFilename("Guide.markdown"), true);
  assert.equal(isSupportedMarkdownDocument("Guide.markdown", "text/plain"), true);
  assert.equal(isSupportedMarkdownDocument("notes.txt", "text/plain"), false);

  const tree = makeSampleWorkspaceTree("editable");
  const index = buildCollectivesWikiTree(tree);

  assert.equal(index.rootLandingPage?.virtualPath, "/Readme.md");
  assert.equal(index.allPages.length, 7); // Excludes Diagram.pdf

  const crumbs = buildBreadcrumbs(
    index,
    "/Engineering/Runbooks/Incident.markdown",
  );
  assert.equal(crumbs.length, 4);
  assert.equal(crumbs[0].virtualPath, "/Readme.md");
  assert.equal(crumbs[1].virtualPath, "/Engineering/README.md");
  assert.equal(crumbs[2].virtualPath, "/Engineering/Runbooks/index.md");
  assert.equal(crumbs[3].isCurrent, true);

  const rootSubs = getSubpagesForPage(index, "/Readme.md");
  assert.ok(rootSubs.length >= 3);
  const engSubs = getSubpagesForPage(index, "/Engineering/README.md");
  assert.equal(engSubs.length, 2);
  assert.deepEqual(getSubpagesForPage(index, "/Engineering/Setup.md"), []);

  // Relative & wikilink resolution
  const rel = resolveWikiLink(index, "/Engineering/README.md", {
    kind: "internal_md",
    target: "./Setup.md",
    fragment: "install",
  });
  assert.equal(rel.resolved, true);
  assert.equal(rel.page.virtualPath, "/Engineering/Setup.md");

  const up = resolveWikiLink(index, "/Engineering/Setup.md", {
    kind: "internal_md",
    target: "../Readme.md",
  });
  assert.equal(up.resolved, true);
  assert.equal(up.page.virtualPath, "/Readme.md");

  const wiki = resolveWikiLink(index, "/Readme.md", {
    kind: "wikilink",
    target: "Engineering/Runbooks/Incident",
  });
  assert.equal(wiki.resolved, true);
  assert.equal(wiki.page.virtualPath, "/Engineering/Runbooks/Incident.markdown");

  // Traversal & non-markdown targets MUST fail closed
  for (const bad of [
    "../../../etc/passwd",
    "..\\..\\secret.md",
    "%2e%2e/%2e%2e/secret.md",
    "%252e%252e/secret.md",
    "./Diagram.pdf",
  ]) {
    const res = resolveWikiLink(index, "/Engineering/Setup.md", {
      kind: "internal_md",
      target: bad,
    });
    assert.equal(res.resolved, false);
    assert.equal(res.rejected, true, `expected ${bad} rejected`);
  }

  // Unresolved link suggestion
  const missing = resolveWikiLink(index, "/Engineering/README.md", {
    kind: "wikilink",
    target: "Runbook Draft",
  });
  assert.equal(missing.resolved, false);
  assert.equal(missing.rejected, undefined);
  assert.equal(missing.suggestedVirtualPath, "/Engineering/Runbook Draft.md");

  // Promotion planning: landing page vs leaf page
  const noPromo = computeNewSubpagePlan(index, "/Engineering/README.md", "API");
  assert.equal(noPromo.requiresPromotion, false);
  assert.equal(noPromo.targetVirtualPath, "/Engineering/API.md");

  const promo = computeNewSubpagePlan(index, "/Guide.md", "Quickstart");
  assert.equal(promo.requiresPromotion, true);
  assert.equal(promo.promoteSourceVirtualPath, "/Guide.md");
  assert.equal(promo.promoteTargetVirtualPath, "/Guide/Readme.md");
  assert.equal(promo.targetVirtualPath, "/Guide/Quickstart.md");

  const newPage = computeNewPagePlan("Engineering", "Postmortem");
  assert.equal(newPage.targetVirtualPath, "/Engineering/Postmortem.md");
});

// ---------------------------------------------------------------------------
// 5. Controller Lifecycle, Watermark Fail-Closed, DLP Guards & Full Scrubbing
// ---------------------------------------------------------------------------

test("MarkdownWikiController enforces Read/Split/Edit, ViewOnly zeroization, unsaved confirm, and full purge scrubbing", async () => {
  await withMockDom(async (_doc, win) => {
    const appliedEdits = [];
    let closedEditable = 0;
    let closedViewOnly = 0;
    let purgedCount = 0;

    const rawViewOnlyBytes = new TextEncoder().encode(
      "# View-Only Wiki\n\n- [ ] Locked task\n",
    );

    const controller = new MarkdownWikiController({
      onViewportPurged: () => {
        purgedCount += 1;
      },
      ipc: {
        editorApplyEdit: async (req) => {
          appliedEdits.push(req);
          return {
            document_session_id: req.document_session_id,
            workspace_id: "ws_collectives_test",
            resource_id: "res_guide",
            original_filename: "Guide.md",
            virtual_path: "/Guide.md",
            format: "markdown",
            revision: 2,
            dirty: true,
            plaintext_bytes: 64,
            plaintext_sha256: "abc",
            opened_at: "2026-01-01T00:00:00Z",
            modified_at: "2026-01-01T00:00:01Z",
            runtime: {
              backend_kind: "embedded",
              health: "healthy",
              external_network_disabled: true,
              disk_persistence_disabled: true,
              restart_count: 0,
              max_restarts: 3,
              active_editor_sessions: 1,
              detail: "ok",
            },
            content: {
              format: "markdown",
              text: req.operation.op === "replace_text" ? req.operation.text : "",
            },
          };
        },
        editorIoCloseDocument: async (req) => {
          closedEditable += 1;
          return {
            document_session_id: req.document_session_id,
            editor_session_closed: true,
            io_channel_closed: true,
            document_session_closed: true,
            purged_targets: 3,
            remaining_io_channels: 0,
          };
        },
        openViewOnlyDescriptor: async (req) => ({
          document_session_id: req.document_session_id,
          workspace_id: "ws_collectives_test",
          resource_id: "res_setup",
          display_name: "Setup.md",
          virtual_path: "/Engineering/Setup.md",
          mime_type: "text/markdown",
          format: "markdown",
          renderer_kind: "markdown_wiki",
          byte_length: rawViewOnlyBytes.length,
          plaintext_sha256: "def",
          access_mode: "view_only",
          watermark_required: true,
          dlp_policy: {
            block_save: true,
            block_print: true,
            block_context_menu: true,
            block_clipboard: true,
            block_drag_drop: true,
            block_selection: true,
            devtools_disabled: true,
            zeroize_on_close: true,
            zero_disk_writes: true,
          },
        }),
        fetchViewOnlyPayload: async () => rawViewOnlyBytes,
        closeViewOnlyDocument: async (req) => {
          closedViewOnly += 1;
          return {
            document_session_id: req.document_session_id,
            closed: true,
            viewer_session_cleared: true,
            purged_targets: 2,
            remaining_open_sessions: 0,
            remaining_viewer_sessions: 0,
            zero_filesystem_writes: true,
            zero_storage_sync_events: true,
          };
        },
      },
    });

    const tree = makeSampleWorkspaceTree("editable");
    const editableOpened = {
      document: {
        document_session_id: "doc-edit-1",
        workspace_id: "ws_collectives_test",
        resource_id: "res_guide",
        opaque_blob_id: "blob_res_guide",
        key_version: 1,
        cipher_suite: "aes-256-gcm",
        claim_id: "claim-1",
        server_key_id: "k1",
        access_mode: "editable",
        watermark_required: true,
        original_filename: "Guide.md",
        virtual_path: "/Guide.md",
        mime_hint: "text/markdown",
        document_version: 1,
        plaintext_bytes: 32,
        plaintext_sha256: "abc",
        created_at: "2026-01-01T00:00:00Z",
        modified_at: "2026-01-01T00:00:00Z",
        opened_at: "2026-01-01T00:00:00Z",
        claim_expires_at: "2099-01-01T00:00:00Z",
      },
      buffer: {
        document_session_id: "doc-edit-1",
        workspace_id: "ws_collectives_test",
        resource_id: "res_guide",
        original_filename: "Guide.md",
        virtual_path: "/Guide.md",
        format: "markdown",
        revision: 1,
        dirty: false,
        plaintext_bytes: 32,
        plaintext_sha256: "abc",
        opened_at: "2026-01-01T00:00:00Z",
        modified_at: "2026-01-01T00:00:00Z",
        runtime: {
          backend_kind: "embedded",
          health: "healthy",
          external_network_disabled: true,
          disk_persistence_disabled: true,
          restart_count: 0,
          max_restarts: 3,
          active_editor_sessions: 1,
          detail: "ok",
        },
        content: {
          format: "markdown",
          text: "# Guide\n\n- [ ] Ship wiki\n",
        },
      },
      channel_id: "ch-1",
      transport_kind: "os_memory_pipe",
      persistence_hardening: {
        disable_autosave: true,
        disable_backups: true,
        disable_lockfiles: true,
        disable_crash_recovery_dumps: true,
        disable_recent_files: true,
      },
      bytes_streamed: 32,
      purged_previous_sessions: 0,
    };

    controller.openEditableBuffer(editableOpened, tree, "sess-1");
    assert.equal(controller.getActiveDocumentSessionId(), "doc-edit-1");
    assert.equal(controller.getViewMode(), "split");

    // Two-layer #44 watermark host invariant: exactly 1 inner wrapper child!
    const hostEl = controller.getWatermarkHostElement();
    assert.equal(hostEl.children.length, 1);
    assert.ok(hostEl.children[0].classList.contains("wiki-surface-content"));

    // Toggle task checkbox -> updates buffer & dispatches editorApplyEdit
    const cbs = findAll(
      controller.getElement(),
      (n) => n.tagName === "INPUT" && n.type === "checkbox",
    );
    assert.equal(cbs.length, 1);
    cbs[0].dispatchEvent({ type: "change" });
    await Promise.resolve();
    assert.equal(controller.isDocumentDirty(), true);
    assert.ok(controller.getDraftText().includes("- [x] Ship wiki"));
    assert.equal(appliedEdits.length, 1);

    // Expand the collapsible Engineering folder in sidebar, then click Setup.md while dirty -> unsaved-edit confirm prompt!
    const expandEngBtn = findAll(
      controller.getElement(),
      (n) => n.getAttribute("aria-label") === "Expand Engineering",
    );
    assert.equal(expandEngBtn.length, 1);
    expandEngBtn[0].click();

    const sidebarBtns = findAll(
      controller.getElement(),
      (n) => n.getAttribute("data-wiki-page-path") === "/Engineering/Setup.md",
    );
    assert.equal(sidebarBtns.length, 1);
    sidebarBtns[0].click();
    assert.ok(
      controller
        .getElement()
        .textContent.includes("You have unsaved changes."),
    );

    // Triggering beforeprint scrubs textarea + DOM synchronously AND notifies Rust to close & zeroize!
    win.dispatchEvent({ type: "beforeprint" });
    const textarea = findAll(
      controller.getElement(),
      (n) => n.tagName === "TEXTAREA",
    )[0];
    assert.equal(textarea.value, "");
    assert.equal(textarea.disabled, true);
    assert.equal(controller.getDraftText(), "");
    assert.equal(controller.getActiveDocumentSessionId(), null);
    assert.ok(controller.getElement().classList.contains("wiki-card-hidden"));
    await Promise.resolve();
    assert.equal(
      closedEditable,
      1,
      "beforeprint in Editable mode MUST notify Rust editorIoCloseDocument",
    );

    // Open in ViewOnly mode: raw bytes MUST be zeroized immediately in finally, mode locked to read!
    const voTree = makeSampleWorkspaceTree("view_only");
    const desc = await controller.openViewOnlyDocument(
      "doc-vo-1",
      "sess-1",
      voTree,
    );
    assert.equal(desc?.renderer_kind, "markdown_wiki");
    assert.equal(controller.getMode(), "view_only");
    assert.equal(controller.getViewMode(), "read");
    controller.setViewMode("edit");
    assert.equal(controller.getViewMode(), "read");
    assert.equal(textarea.value, "", "textarea must stay empty in ViewOnly mode");
    assert.ok(
      rawViewOnlyBytes.every((b) => b === 0),
      "raw ViewOnly Uint8Array MUST be zeroized immediately after UTF-8 decode",
    );

    // Triggering beforeprint in ViewOnly mode scrubs DOM AND notifies Rust closeViewOnlyDocument!
    win.dispatchEvent({
      type: "beforeprint",
      preventDefault() {},
      stopPropagation() {},
    });
    assert.equal(controller.getActiveDocumentSessionId(), null);
    await Promise.resolve();
    assert.equal(
      closedViewOnly,
      1,
      "beforeprint in ViewOnly mode MUST notify Rust closeViewOnlyDocument",
    );
    assert.equal(closedEditable, 1);
    assert.ok(purgedCount >= 2);

    // Verify DesktopWatermarkCoordinator + DisplayProtection fail-closed hooks purge wiki!
    let wikiPurgeReasons = [];
    const coord = new DesktopWatermarkCoordinator({
      getActiveSessionId: () => "sess-1",
      isDocumentActive: () => true,
      getDocumentWatermarkSpec: async () => {
        throw new Error("unavailable");
      },
      syncEditorWatermarkSpec: () => {},
      syncEditorWatermarkError: () => {},
      lockEditorViewportFailClosed: () => {},
      getDisplayedViewerDocId: () => null,
      purgeViewerLocalOnly: () => {},
      getDisplayedWikiDocId: () => "doc-edit-1",
      purgeWikiLocalOnly: (reason) => wikiPurgeReasons.push(reason),
      onStateChanged: () => {},
    });
    coord.recordRuntimeFailClosed("doc-edit-1", "tamper_detected");
    assert.deepEqual(wikiPurgeReasons, ["watermark_fail_closed"]);

    applyDisplayProtectionPolicySnapshot(
      {
        configured_mode: "strict",
        enforcement: "fail_closed",
        sensitive_documents_allowed: false,
        denial_reason: "screen_capture_active",
        windows: [],
      },
      true,
      {
        setDisplayProtection: () => {},
        purgeWorkspaceBrowser: () => {},
        destroyAllWatermarks: () => {},
        wipeEditorViewport: () => {},
        purgeViewerLocalOnly: () => {},
        purgeWikiLocalOnly: (reason) => wikiPurgeReasons.push(reason),
        clearOpenDocumentSessions: () => {},
        setErrorBanner: () => {},
        setNoticeBanner: () => {},
        clearAuthSecretInputs: () => {},
        clearLocalActiveSessionState: () => {},
        render: () => {},
        refreshSnapshot: () => {},
      },
    );
    assert.ok(wikiPurgeReasons.includes("display_protection_failed"));
  });
});

// ---------------------------------------------------------------------------
// 5b. Iteration 2 Adversarial Hardening & Lifecycle Regression Suite
// ---------------------------------------------------------------------------

test("toggleTaskCheckboxAtLine resists ReDoS (N=2000) and refuses frontmatter, fenced, and indented code blocks", () => {
  // H1: Linear-time ReDoS check (N=2000 repeated `> ` prefixes must complete in < 50ms)
  const redosLine = `${"> ".repeat(2000)}x`;
  const t0 = performance.now();
  const redosRes = toggleTaskCheckboxAtLine(redosLine, 0);
  const elapsedMs = performance.now() - t0;
  assert.equal(redosRes, null);
  assert.ok(
    elapsedMs < 100,
    `expected linear-time regex (< 100 ms), took ${elapsedMs.toFixed(1)} ms`,
  );

  // M1: 4-space indented code block `- [ ]` parses as code_block, NOT a live list checkbox
  const indentedDoc = parseMarkdownDocument(
    "    - [ ] indented code\n\n- [ ] real task\n",
  );
  assert.equal(indentedDoc.blocks.length, 2);
  assert.equal(indentedDoc.blocks[0].type, "code_block");
  assert.equal(indentedDoc.blocks[1].type, "list");
  assert.equal(
    toggleTaskCheckboxAtLine("    - [ ] indented code\n\n- [ ] real task\n", 0),
    null,
  );
  assert.ok(
    toggleTaskCheckboxAtLine("    - [ ] indented code\n\n- [ ] real task\n", 2)?.includes(
      "- [x] real task",
    ),
  );

  // M1: Fenced code block & YAML frontmatter task lines MUST NOT be mutated
  assert.equal(
    toggleTaskCheckboxAtLine("```markdown\n- [ ] inside fence\n```", 1),
    null,
  );
  assert.equal(
    toggleTaskCheckboxAtLine("~~~\n- [ ] inside tilde fence\n~~~", 1),
    null,
  );
  assert.equal(
    toggleTaskCheckboxAtLine("---\ntags:\n- [ ] fake\n---\nBody", 2),
    null,
  );
});

test("Parser blocks HTML5 zero-padded/semicolon-less/nested entities, tab-ref URLs, ref-style images, encoded backslash, and runs in linear time", () => {
  // URL obfuscation & ref-images
  const raw = [
    "[z1](javascript&#00000000000058;alert(1))",
    "[z2](javascript&#58alert(1))",
    "[z3](&amp;amp;amp;#106;avascript:alert(1))",
    "[z4](&amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;#106;avascript:alert(1))",
    "<javascript&#00000000000058;alert(1)>",
    "[[javascript&#58alert(1)]]",
    "[tab][z]",
    "[bs](%5cevil.example)",
    "[dbl](%252e%252e/secret.md)",
    "[trip](%25252e%25252e/secret.md)",
    "![tracker][img]",
    "![tracker2][]",
    "",
    "[z]: java\tscript:alert(1)",
    "[img]: ./local.png",
    "[tracker2]: ./sub.md",
  ].join("\n");

  const parsed = parseMarkdownDocument(raw);
  assert.equal(parsed.blockedExternalCount, 12);

  let internalLinks = 0;
  let blockedImages = 0;
  for (const b of parsed.blocks) {
    if (b.type === "paragraph") {
      for (const node of b.children) {
        if (
          (node.type === "link" && node.kind === "internal_md") ||
          node.type === "wikilink"
        ) {
          internalLinks += 1;
        }
        if (node.type === "image_blocked") {
          blockedImages += 1;
        }
      }
    }
  }
  assert.equal(internalLinks, 0, "zero adversarial links/ref-images may become internal links");
  assert.equal(blockedImages, 2, "both reference-style images must emit image_blocked");

  assert.equal(classifyMarkdownUrl("%5cevil.example").kind, "blocked_dangerous");
  assert.equal(classifyMarkdownUrl("%252e%252e/secret.md").kind, "blocked_dangerous");
  assert.equal(classifyMarkdownUrl("%25252e%25252e/secret.md").kind, "blocked_dangerous");

  // HTML5 legacy semicolon-less `&amp` entity decoding MUST classify all 3 variants as blocked_dangerous
  for (const legacyUrl of [
    "javascript&amp#58;alert(1)",
    "javascript&amp#x3a;alert(1)",
    "javascript&amp&amp#58;alert(1)",
  ]) {
    assert.equal(
      classifyMarkdownUrl(legacyUrl).kind,
      "blocked_dangerous",
      `expected classifyMarkdownUrl(${legacyUrl}) -> blocked_dangerous`,
    );
    const lp = parseMarkdownDocument(`[a](${legacyUrl})`);
    assert.equal(lp.blockedExternalCount, 1);
    const para = lp.blocks[0];
    assert.equal(para?.type, "paragraph");
    const linkNode = para?.children?.[0];
    assert.equal(linkNode?.type, "link");
    assert.equal(linkNode?.kind, "blocked_dangerous");
  }

  // CommonMark §6.1 exact-length atomic backticks: ``code` stays literal, ``foo`bar`` -> inline_code
  const unclosedTickDoc = parseMarkdownDocument("``code`");
  assert.equal(unclosedTickDoc.blocks[0]?.type, "paragraph");
  assert.deepEqual(unclosedTickDoc.blocks[0]?.children, [
    { type: "text", value: "``code`" },
  ]);
  const exactTickDoc = parseMarkdownDocument("``foo`bar``");
  assert.deepEqual(exactTickDoc.blocks[0]?.children, [
    { type: "inline_code", value: "foo`bar" },
  ]);

  // Linear-time inline parsing (< 100 ms) on ALL pathological unclosed/backtick/autolink/ref/image payloads
  let decreasingTicks = "x ";
  for (let k = 80; k >= 1; k -= 1) {
    decreasingTicks += "`".repeat(k) + " ";
  }
  decreasingTicks += "a".repeat(20_000);

  const linearPayloads = [
    "[".repeat(50_000),
    "[[".repeat(25_000),
    "[a](b".repeat(10_000),
    "x" + "`".repeat(25_000),
    "a " + "`".repeat(16_000),
    "x" + "`".repeat(5_000) + "a".repeat(20_000),
    "```".repeat(20_000),
    "x " + "```".repeat(20_000),
    decreasingTicks,
    "<".repeat(25_000) + ">",
    "<".repeat(10_000) + "a".repeat(40_000) + ">",
    "<a".repeat(25_000) + " >",
    "[".repeat(25_000) + "][]",
    "[".repeat(10_000) + "][" + "a".repeat(40_000) + "]",
    "![".repeat(15_000) + "]",
    "![a".repeat(25_000) + "]",
    // With non-empty refLinks map too
    "[x]: ./a.md\n\n" + "[".repeat(25_000) + "][]",
    "[x]: ./a.md\n\n" + "[".repeat(10_000) + "][" + "a".repeat(40_000) + "]",
    "[x]: ./a.md\n\n" + "![a".repeat(25_000) + "]",
  ];
  for (let idx = 0; idx < linearPayloads.length; idx += 1) {
    const payload = linearPayloads[idx];
    const t0 = performance.now();
    const res = parseMarkdownDocument(payload);
    const ms = performance.now() - t0;
    assert.ok(res.blocks.length >= 1);
    assert.ok(
      ms < 100,
      `payload #${idx} expected linear-time parse (< 100 ms), took ${ms.toFixed(1)} ms`,
    );
  }
});

test("Collectives tree rejects multi-encoded traversal, dotfiles, bad computeNewPagePlan folders, normalizes missing leading slash, and builds demoted index.md breadcrumbs", () => {
  const tree = {
    workspace_id: "ws_l3",
    display_name: "Team",
    access_mode: "editable",
    manifest_revision: 1,
    entries: [
      {
        virtual_path: "Engineering/Setup.md",
        name: "Setup.md",
        opaque_blob_id: "b1",
        resource_id: "res_setup",
        category: "markdown",
        mime_hint: "text/markdown",
        effective_permission: "edit",
        open_action: "edit",
      },
      {
        virtual_path: "/Precedence/Readme.md",
        name: "Readme.md",
        opaque_blob_id: "b2",
        resource_id: "res_p_readme",
        category: "markdown",
        mime_hint: "text/markdown",
        effective_permission: "edit",
        open_action: "edit",
      },
      {
        virtual_path: "/Precedence/index.md",
        name: "index.md",
        opaque_blob_id: "b3",
        resource_id: "res_p_index",
        category: "markdown",
        mime_hint: "text/markdown",
        effective_permission: "edit",
        open_action: "edit",
      },
    ],
  };

  const index = buildCollectivesWikiTree(tree);
  // Missing leading `/` entry is normalized & indexed cleanly
  assert.ok(index.byVirtualPath.has("/Engineering/Setup.md"));
  assert.equal(
    index.byVirtualPath.get("/Engineering/Setup.md")?.virtualPath,
    "/Engineering/Setup.md",
  );
  const resolvedNormalized = resolveWikiLink(index, "/Precedence/Readme.md", {
    kind: "internal_md",
    target: "../Engineering/Setup.md",
  });
  assert.equal(resolvedNormalized.resolved, true);
  assert.equal(resolvedNormalized.page.resourceId, "res_setup");

  // Demoted `/Precedence/index.md` preserves its own breadcrumb and resourceId
  const indexCrumbs = buildBreadcrumbs(index, "/Precedence/index.md");
  assert.equal(indexCrumbs.length, 3);
  assert.equal(indexCrumbs[1].label, "Precedence");
  assert.equal(indexCrumbs[1].isCurrent, false);
  assert.equal(indexCrumbs[2].label, "index");
  assert.equal(indexCrumbs[2].isCurrent, true);
  assert.equal(indexCrumbs[2].resourceId, "res_p_index");

  // Demoted `/Precedence/index.md` plans leaf promotion on `+ New Subpage`, while active `/Precedence/Readme.md` creates directly
  const demotedPlan = computeNewSubpagePlan(
    index,
    "/Precedence/index.md",
    "Child Note",
  );
  assert.equal(demotedPlan.requiresPromotion, true);
  assert.equal(demotedPlan.promoteSourceVirtualPath, "/Precedence/index.md");
  assert.equal(demotedPlan.promoteSourceResourceId, "res_p_index");
  assert.equal(demotedPlan.promoteTargetVirtualPath, "/Precedence/index/Readme.md");
  assert.equal(demotedPlan.targetVirtualPath, "/Precedence/index/Child Note.md");

  const activeLandingPlan = computeNewSubpagePlan(
    index,
    "/Precedence/Readme.md",
    "Child Note",
  );
  assert.equal(activeLandingPlan.requiresPromotion, false);
  assert.equal(activeLandingPlan.targetVirtualPath, "/Precedence/Child Note.md");

  // Triple-encoded traversal and bare dotfiles are rejected fail-closed
  for (const badTarget of [
    "%25252e%25252e/x.md",
    "%252525252e%252525252e/x.md",
    ".md",
    "..md",
    ".markdown",
    "..markdown",
    "/.md",
    "/..md",
  ]) {
    const res = resolveWikiLink(index, "/Engineering/Setup.md", {
      kind: "internal_md",
      target: badTarget,
    });
    assert.equal(res.resolved, false);
    assert.equal(res.rejected, true, `expected ${badTarget} to be rejected`);
  }

  // computeNewPagePlan rejects traversal folder paths fail-closed
  assert.throws(() => computeNewPagePlan("../../escape", "Note"));
});

test("MarkdownWikiController handles mid-flight ViewOnly close, pageMetadataCache scrubbing, watermarkFailClosedReason, flushPendingEdit retry, create cancellation, device_id, and dirty leaf promotion confirm", async () => {
  await withMockDom(async (_doc, win) => {
    const closedViewOnlyIds = [];
    const createdPageReqs = [];
    let onPageCreatedCalls = 0;
    let applyEditCalls = 0;
    let shouldFailEdit = true;
    let resolveInflightPayload = null;
    const lateBytes = new TextEncoder().encode("# Late Secret\n");

    const controller = new MarkdownWikiController({
      getDeviceId: () => "dev-mac-98",
      onPageCreated: async () => {
        onPageCreatedCalls += 1;
      },
      ipc: {
        openViewOnlyDescriptor: async (req) => ({
          document_session_id: req.document_session_id,
          workspace_id: "ws_collectives_test",
          resource_id: "res_vo",
          virtual_path: "/Docs/Guide.md",
          original_filename: "Guide.md",
          format: "markdown",
          mime_type: "text/markdown",
          renderer_kind: "markdown_wiki",
          plaintext_bytes: lateBytes.length,
          plaintext_sha256: "deadbeef",
          watermark_required: true,
          dlp_policy: {
            block_print: true,
            block_save_as: true,
            block_clipboard: true,
            block_context_menu: true,
            block_drag_drop: true,
            block_selection: true,
            devtools_disabled: true,
            zeroize_on_close: true,
            zero_disk_writes: true,
          },
        }),
        fetchViewOnlyPayload: async () =>
          new Promise((resolve) => {
            resolveInflightPayload = resolve;
          }),
        closeViewOnlyDocument: async (req) => {
          closedViewOnlyIds.push(req.document_session_id);
          return {
            document_session_id: req.document_session_id,
            closed: true,
            viewer_session_cleared: true,
            purged_targets: 1,
            remaining_open_sessions: 0,
            remaining_viewer_sessions: 0,
            zero_filesystem_writes: true,
            zero_storage_sync_events: true,
          };
        },
        editorApplyEdit: async (req) => {
          applyEditCalls += 1;
          if (shouldFailEdit) {
            shouldFailEdit = false;
            throw new Error("transient IPC failure");
          }
          return {
            document_session_id: req.document_session_id,
            workspace_id: "ws_collectives_test",
            resource_id: "res_guide",
            original_filename: "Guide.md",
            virtual_path: "/Guide.md",
            format: "markdown",
            revision: 2,
            dirty: true,
            plaintext_bytes: 20,
            plaintext_sha256: "abc",
            opened_at: "2026-01-01T00:00:00Z",
            modified_at: "2026-01-01T00:00:00Z",
            runtime: {
              backend_kind: "embedded",
              health: "healthy",
              external_network_disabled: true,
              disk_persistence_disabled: true,
              restart_count: 0,
              max_restarts: 3,
              active_editor_sessions: 1,
              detail: "ok",
            },
            content: {
              format: "markdown",
              text: req.operation.text ?? "",
            },
          };
        },
        editorIoCloseDocument: async (req) => ({
          document_session_id: req.document_session_id,
          closed_editor_session: true,
          closed_document_session: true,
          purged_targets: 2,
          remaining_editor_sessions: 0,
          remaining_open_sessions: 0,
        }),
        wikiCreatePage: async (req) => {
          createdPageReqs.push(req);
          await new Promise((r) => setTimeout(r, 15));
          return {
            workspace_id: req.workspace_id,
            resource_id: "res_new",
            virtual_path: req.virtual_path,
            opaque_blob_id: "blob_new",
            manifest_revision: 5,
            closed_stale_sessions: 0,
          };
        },
      },
    });

    const tree = makeSampleWorkspaceTree("editable");
    const makeEditableDoc = (docId, virtualPath, text) => ({
      document: {
        document_session_id: docId,
        workspace_id: "ws_collectives_test",
        resource_id: "res_guide",
        opaque_blob_id: "blob_res_guide",
        key_version: 1,
        cipher_suite: "aes-256-gcm",
        claim_id: "claim-1",
        server_key_id: "k1",
        access_mode: "editable",
        watermark_required: true,
        original_filename: virtualPath.split("/").pop(),
        virtual_path: virtualPath,
        mime_hint: "text/markdown",
        document_version: 1,
        plaintext_bytes: text.length,
        plaintext_sha256: "abc",
        created_at: "2026-01-01T00:00:00Z",
        modified_at: "2026-01-01T00:00:00Z",
        opened_at: "2026-01-01T00:00:00Z",
        claim_expires_at: "2099-01-01T00:00:00Z",
      },
      buffer: {
        document_session_id: docId,
        workspace_id: "ws_collectives_test",
        resource_id: "res_guide",
        original_filename: virtualPath.split("/").pop(),
        virtual_path: virtualPath,
        format: "markdown",
        revision: 1,
        dirty: false,
        plaintext_bytes: text.length,
        plaintext_sha256: "abc",
        opened_at: "2026-01-01T00:00:00Z",
        modified_at: "2026-01-01T00:00:00Z",
        runtime: {
          backend_kind: "embedded",
          health: "healthy",
          external_network_disabled: true,
          disk_persistence_disabled: true,
          restart_count: 0,
          max_restarts: 3,
          active_editor_sessions: 1,
          detail: "ok",
        },
        content: { format: "markdown", text },
      },
    });

    // 1. H2: Mid-flight openViewOnlyDocument cancel MUST call closeViewOnlyDocument & zeroize late bytes!
    const inflightPromise = controller.openViewOnlyDocument(
      "doc-inflight-vo",
      "sess-1",
      tree,
    );
    assert.equal(controller.getDisplayedDocumentSessionId(), "doc-inflight-vo");
    assert.equal(controller.getMode(), "view_only");
    await Promise.resolve();
    await controller.closeActiveDocument({
      notifyRust: true,
      reason: "user_cancel",
    });
    assert.deepEqual(closedViewOnlyIds, ["doc-inflight-vo"]);
    resolveInflightPayload(lateBytes);
    await inflightPromise;
    assert.ok(
      lateBytes.every((b) => b === 0),
      "late cancelled ViewOnly bytes MUST be zeroized",
    );
    assert.equal(controller.getActiveDocumentSessionId(), null);

    // 1b. H2 switch race: switching from open Editable doc -> in-flight ViewOnly doc MUST
    //     scrub previous Editable DOM/textarea synchronously and allow mid-flight lockFailClosed!
    controller.openEditableBuffer(
      makeEditableDoc("doc-ed-old", "/Guide.md", "# Old Editable Secret\n"),
      tree,
      "sess-1",
    );
    assert.ok(controller.getElement().textContent.includes("Old Editable Secret"));
    const switchPromise = controller.openViewOnlyDocument(
      "doc-vo-switch",
      "sess-1",
      tree,
    );
    assert.equal(
      controller.getElement().textContent.includes("Old Editable Secret"),
      false,
      "previous Editable DOM MUST be scrubbed synchronously before awaiting ViewOnly IPC",
    );
    assert.equal(controller.getDisplayedDocumentSessionId(), "doc-vo-switch");
    await Promise.resolve();
    controller.lockFailClosed("doc-vo-switch", "midflight_tamper");
    assert.equal(controller.getFailClosedReason(), "midflight_tamper");
    const lateSwitchBytes = new TextEncoder().encode("# Late Switch Secret\n");
    resolveInflightPayload(lateSwitchBytes);
    await switchPromise;
    assert.ok(
      lateSwitchBytes.every((b) => b === 0),
      "late ViewOnly payload after mid-flight lockFailClosed MUST be zeroized",
    );
    assert.equal(controller.getActiveDocumentSessionId(), null);

    // 2. H3: pageMetadataCache MUST be scrubbed on purgeLocalOnly(..., false) / beforeprint
    controller.openEditableBuffer(
      makeEditableDoc(
        "doc-secret-fm",
        "/Readme.md",
        "---\ntitle: TOP_SECRET_MERGER_TITLE\n---\n# TOP_SECRET_HEADING\n",
      ),
      tree,
      "sess-1",
    );
    assert.ok(controller.getElement().textContent.includes("TOP_SECRET_MERGER_TITLE"));
    win.dispatchEvent({ type: "beforeprint" });
    await Promise.resolve();
    controller.openEditableBuffer(
      makeEditableDoc("doc-other", "/Guide.md", "# Public Guide\n"),
      tree,
      "sess-1",
    );
    assert.equal(
      controller.getElement().textContent.includes("TOP_SECRET_MERGER_TITLE"),
      false,
      "purged document frontmatter title MUST NOT survive in pageMetadataCache",
    );

    // 3. M3: lockFailClosed and syncWatermarkError MUST preserve watermarkFailClosedReason
    controller.lockFailClosed("doc-other", "watermark_canvas_tampered");
    assert.equal(controller.getFailClosedReason(), "watermark_canvas_tampered");
    controller.openEditableBuffer(
      makeEditableDoc("doc-wm-err", "/Guide.md", "# Guide\n"),
      tree,
      "sess-1",
    );
    controller.syncWatermarkError("doc-wm-err", "watermark_spec_expired");
    assert.equal(controller.getFailClosedReason(), "watermark_spec_expired");

    // 4. M4: flushPendingEdit MUST restore pendingEditFlush after transient failure so retry succeeds
    controller.openEditableBuffer(
      makeEditableDoc("doc-flush", "/Guide.md", "# Guide\n"),
      tree,
      "sess-1",
    );
    const textarea = findAll(
      controller.getElement(),
      (n) => n.tagName === "TEXTAREA",
    )[0];
    textarea.value = "# Guide Edited\n";
    textarea.dispatchEvent({ type: "input" });
    await assert.rejects(() => controller.flushPendingEdit(), /transient IPC failure/);
    assert.equal(applyEditCalls, 1);
    await controller.flushPendingEdit();
    assert.equal(applyEditCalls, 2);

    // 5. Dirty leaf promotion via `+ New Subpage` prompts unsaved_confirm first!
    const newSubBtn = findAll(
      controller.getElement(),
      (n) => n.tagName === "BUTTON" && n.textContent === "+ New Subpage",
    )[0];
    assert.ok(newSubBtn);
    newSubBtn.click();
    assert.ok(
      controller.getElement().textContent.includes("You have unsaved changes."),
      "dirty leaf promotion must warn via unsaved_confirm before discarding edits",
    );

    // 6. M2 + device_id: Dirty `+ New Page` triggers unsaved_confirm; after confirming,
    //    in-flight wikiCreatePage forwards device_id and cancels on purgeLocalOnly!
    const newPageBtn = findAll(
      controller.getElement(),
      (n) => n.tagName === "BUTTON" && n.textContent === "+ New Page",
    )[0];
    assert.ok(newPageBtn);
    newPageBtn.click();
    assert.ok(
      controller.getElement().textContent.includes("You have unsaved changes."),
      "dirty + New Page must warn via unsaved_confirm before opening create form",
    );
    const discardBtn = findAll(
      controller.getElement(),
      (n) => n.tagName === "BUTTON" && n.textContent === "Discard & Continue",
    )[0];
    assert.ok(discardBtn, "Discard & Navigate button must appear in unsaved_confirm");
    discardBtn.click();
    const titleInput = findAll(
      controller.getElement(),
      (n) => n.tagName === "INPUT" && n.name === "wiki_new_page_title",
    )[0];
    const passInputs = findAll(
      controller.getElement(),
      (n) => n.tagName === "INPUT" && n.type === "password",
    );
    assert.equal(
      passInputs.length,
      0,
      "Wave 2 wiki create form must contain ZERO passphrase inputs",
    );
    const form = findAll(
      controller.getElement(),
      (n) => n.tagName === "FORM",
    )[0];
    titleInput.value = "Post Lock Page";
    form.dispatchEvent({ type: "submit", preventDefault: () => {} });
    controller.purgeLocalOnly("session_locked", true);
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(createdPageReqs.length, 1);
    assert.equal(createdPageReqs[0].device_id, "dev-mac-98");
    assert.equal(
      onPageCreatedCalls,
      0,
      "cancelled in-flight wikiCreatePage MUST NOT invoke onPageCreated after purge",
    );
  });
});

test("main.ts wires ViewOnly->ViewOnly session close, watermark ordering, and Editable mode preservation", () => {
  const mainRaw = fs
    .readFileSync(path.join(UI_SRC_DIR, "main.ts"), "utf8")
    .replace(/\r\n/g, "\n");
  assert.ok(
    mainRaw.includes("closePreviousWikiSessionIfDifferent"),
    "main.ts must close previous ViewOnly/Editable wiki sessions on navigation",
  );
  assert.ok(
    mainRaw.includes("closeViewOnlyDocument({"),
    "main.ts must invoke closeViewOnlyDocument when switching away from a ViewOnly wiki page",
  );
  assert.ok(
    mainRaw.includes("openExistingEditableMarkdownInWiki"),
    "main.ts must preserve Editable mode via editorOpenSession instead of downgrading to ViewOnly",
  );
  assert.ok(
    mainRaw.includes("if (doc.watermark_required || wmError)"),
    "mountWikiWatermarkForDocument must guard on doc.watermark_required || wmError",
  );
  // Post-lock & post-display-capture-loss plaintext resurrection guards across navigation awaits
  assert.ok(
    mainRaw.includes("function isWikiDocumentStillEligibleForDisplay("),
    "main.ts must define isWikiDocumentStillEligibleForDisplay guard helper",
  );
  const eligibilityFnStart = mainRaw.indexOf(
    "function isWikiDocumentStillEligibleForDisplay(",
  );
  const eligibilityFnBody = mainRaw.slice(
    eligibilityFnStart,
    mainRaw.indexOf("function mountWikiWatermarkForDocument("),
  );
  assert.ok(eligibilityFnBody.includes("isDisplayProtectionBlocked()"));
  assert.ok(eligibilityFnBody.includes('state.session?.status !== "authenticated"'));
  assert.ok(eligibilityFnBody.includes("open_document_sessions.some("));
  assert.ok(eligibilityFnBody.includes("watermarkCoordinator.isTamperLocked("));
  assert.ok(eligibilityFnBody.includes("watermarkCoordinator.getSpec("));

  const mountFnStart = mainRaw.indexOf(
    "function mountWikiWatermarkForDocument(",
  );
  assert.notEqual(
    mountFnStart,
    -1,
    "main.ts must define mountWikiWatermarkForDocument",
  );
  const mountFnHead = mainRaw.slice(mountFnStart, mountFnStart + 650);
  assert.ok(
    mountFnHead.includes("isDisplayProtectionBlocked()") &&
      mountFnHead.includes('wikiController.purgeLocalOnly("session_inactive", true)'),
    "mountWikiWatermarkForDocument must purgeLocalOnly fail-closed when unauthenticated or display-blocked",
  );

  // Eligibility MUST be re-checked at least 4 times (openExistingEditableMarkdownInWiki,
  // handleOpenDocument Editable branch, handleOpenDocument generic branch, handleOpenInMarkdownWiki)
  const eligibilityCallCount = (
    mainRaw.match(/!isWikiDocumentStillEligibleForDisplay\(doc\)/g) ?? []
  ).length;
  assert.ok(
    eligibilityCallCount >= 4,
    `expected >= 4 post-await isWikiDocumentStillEligibleForDisplay checks, found ${eligibilityCallCount}`,
  );
  assert.ok(
    mainRaw.includes('wikiController.purgeLocalOnly("session_inactive", false)'),
    "post-await eligibility failure must purgeLocalOnly without rendering plaintext",
  );
});

// ---------------------------------------------------------------------------
// 6. Static CSP & Zero-XSS Source Audit (Frozen tauri.conf.json & Capabilities)
// ---------------------------------------------------------------------------

test("Static CSP compliance audit for Markdown wiki sources and frozen Tauri security configs", () => {
  const tsFiles = [
    "markdownParser.ts",
    "markdownWikiTree.ts",
    "markdownWiki.ts",
  ];
  const forbiddenPatterns = [
    /\binnerHTML\b/,
    /\bouterHTML\b/,
    /\binsertAdjacentHTML\b/,
    /\bdocument\.write\b/,
    /\bDOMParser\b/,
    /\beval\s*\(/,
    /\bnew\s+Function\b/,
    /<iframe\b/i,
    /\bcreateObjectURL\b/,
    /setAttribute\s*\(\s*["']style["']/,
    /createElement\s*\(\s*["']style["']/,
    /\.style\s*\./,
    /["'`]blob:/,
    /https?:\/\//i,
    /\bDate\.now\s*\(/,
    /\blocalStorage\b/,
    /\bsessionStorage\b/,
    /\bwindow\.prompt\s*\(/,
    /import\s+["'][^"']+\.css["']/,
  ];

  for (const name of tsFiles) {
    const raw = fs.readFileSync(path.join(UI_SRC_DIR, name), "utf8");
    const stripped = raw
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/[^\n]*/g, "");
    for (const pat of forbiddenPatterns) {
      assert.equal(
        pat.test(stripped),
        false,
        `Forbidden pattern ${pat} found in ${name}`,
      );
    }
  }

  const cssRaw = fs.readFileSync(
    path.join(UI_SRC_DIR, "markdownWiki.css"),
    "utf8",
  );
  assert.ok(
    cssRaw.includes("@media print"),
    "markdownWiki.css must include @media print suppression",
  );

  // Verify frozen Tauri CSP and capabilities remain strictly hardened.
  const tauriConf = JSON.parse(
    fs.readFileSync(path.join(DESKTOP_ROOT, "tauri.conf.json"), "utf8"),
  );
  const csp = tauriConf.app.security.csp;
  assert.ok(!csp.includes("unsafe-inline"));
  assert.ok(!csp.includes("unsafe-eval"));
  assert.ok(!csp.includes("blob:"));

  const cap = JSON.parse(
    fs.readFileSync(
      path.join(DESKTOP_ROOT, "capabilities/desktop-core.json"),
      "utf8",
    ),
  );
  assert.deepEqual(cap.permissions, [
    "core:event:allow-listen",
    "core:event:allow-unlisten",
  ]);
});

test("parseMarkdownDocument never spins or truncates on non-ASCII/tab-prefixed blockquotes or block markers", () => {
  const payloads = [
    " \t>\n\n# Real Heading\n\nBody paragraph.",
    "   \t>\n\n# Real Heading\n\nBody paragraph.",
    "\u00A0> quoted\n\n# Real Heading\n\nBody paragraph.",
    "\u3000> x\n\n# Real Heading\n\nBody paragraph.",
    "\x0c> x\n\n# Real Heading\n\nBody paragraph.",
    "\x0b> x\n\n# Real Heading\n\nBody paragraph.",
    "\uFEFF> x\n\n# Real Heading\n\nBody paragraph.",
    "\u00A0# Not Heading\n\n# Real Heading\n\nBody paragraph.",
    " \t- not list\n\n# Real Heading\n\nBody paragraph.",
    "\u00A0```rs\n\n# Real Heading\n\nBody paragraph.",
  ];

  for (const payload of payloads) {
    const parsed = parseMarkdownDocument(payload);
    assert.ok(
      parsed.blocks.length <= 4,
      `payload ${JSON.stringify(payload)} must not amplify blocks (got ${parsed.blocks.length})`,
    );
    assert.ok(
      parsed.headings.some((h) => h.text === "Real Heading"),
      `payload ${JSON.stringify(payload)} must preserve # Real Heading in TOC`,
    );
    const hasTrailingBody = parsed.blocks.some(
      (b) =>
        b.type === "paragraph" &&
        b.children.some(
          (c) => c.type === "text" && c.value.includes("Body paragraph."),
        ),
    );
    assert.ok(
      hasTrailingBody,
      `payload ${JSON.stringify(payload)} must not truncate trailing paragraph`,
    );
  }

  // Minimal 3-byte `" \t>"` must produce 1 paragraph block (never 16,384 empty blockquotes).
  const minimal = parseMarkdownDocument(" \t>");
  assert.equal(minimal.blocks.length, 1);
  assert.equal(minimal.blocks[0]?.type, "paragraph");

  // Valid CommonMark §5.1 blockquote (0..=3 ASCII spaces before `>`) still parses as blockquote.
  const validBq = parseMarkdownDocument("   > Valid quote\n> Second line");
  assert.equal(validBq.blocks.length, 1);
  assert.equal(validBq.blocks[0]?.type, "blockquote");

  // Demoted root `/index.md` alongside `/Readme.md` also preserves breadcrumbs and plans leaf promotion.
  const rootPrecIndex = buildCollectivesWikiTree({
    workspace_id: "ws_root_prec",
    display_name: "Root Prec",
    access_mode: "editable",
    manifest_revision: 1,
    entries: [
      {
        virtual_path: "/Readme.md",
        name: "Readme.md",
        opaque_blob_id: "b_rr",
        resource_id: "res_root_readme",
        category: "markdown",
        mime_hint: "text/markdown",
        effective_permission: "edit",
        open_action: "edit",
      },
      {
        virtual_path: "/index.md",
        name: "index.md",
        opaque_blob_id: "b_ri",
        resource_id: "res_root_index",
        category: "markdown",
        mime_hint: "text/markdown",
        effective_permission: "edit",
        open_action: "edit",
      },
    ],
  });
  const rootIdxCrumbs = buildBreadcrumbs(rootPrecIndex, "/index.md");
  assert.equal(rootIdxCrumbs.length, 2);
  assert.equal(rootIdxCrumbs[0].resourceId, "res_root_readme");
  assert.equal(rootIdxCrumbs[0].isCurrent, false);
  assert.equal(rootIdxCrumbs[1].label, "index");
  assert.equal(rootIdxCrumbs[1].resourceId, "res_root_index");
  assert.equal(rootIdxCrumbs[1].isCurrent, true);

  const rootIdxPlan = computeNewSubpagePlan(
    rootPrecIndex,
    "/index.md",
    "Root Child",
  );
  assert.equal(rootIdxPlan.requiresPromotion, true);
  assert.equal(rootIdxPlan.promoteSourceVirtualPath, "/index.md");
  assert.equal(rootIdxPlan.promoteTargetVirtualPath, "/index/Readme.md");
  assert.equal(rootIdxPlan.targetVirtualPath, "/index/Root Child.md");
});

test("[PR2 Item 6] Unsaved wiki edits trigger unsaved_confirm before + New Page, unresolved [[wikilink]], and + New Subpage on Readme.md", async () => {
  await withMockDom(async () => {
    const tree = makeSampleWorkspaceTree("editable");

    const controller = new MarkdownWikiController({
      getDeviceId: () => "dev-wiki-dirty",
      ipc: {
        editorApplyEdit: async () => ({}),
        editorSaveDocument: async () => ({}),
        editorIoCloseDocument: async () => ({}),
        openViewOnlyDescriptor: async () => ({}),
        fetchViewOnlyPayload: async () => new Uint8Array(),
        closeViewOnlyDocument: async () => ({}),
        wikiCreatePage: async () => ({}),
        wikiCreateSubpage: async () => ({}),
      },
    });

    controller.openEditableBuffer(
      {
        document: {
          document_session_id: "doc-readme-dirty",
          workspace_id: tree.workspace_id,
          resource_id: "res_root_readme",
          opaque_blob_id: "blob_res_root_readme",
          key_version: 1,
          cipher_suite: "aes-256-gcm",
          claim_id: "claim-1",
          server_key_id: "kid-1",
          access_mode: "editable",
          watermark_required: false,
          original_filename: "Readme.md",
          virtual_path: "/Readme.md",
          mime_hint: "text/markdown",
          document_version: 1,
          plaintext_bytes: 40,
          plaintext_sha256: "abc",
          created_at: "2026-01-01T00:00:00Z",
          modified_at: "2026-01-01T00:00:00Z",
          claim_expires_at: "2099-01-01T00:00:00Z",
        },
        buffer: {
          document_session_id: "doc-readme-dirty",
          workspace_id: tree.workspace_id,
          resource_id: "res_root_readme",
          original_filename: "Readme.md",
          virtual_path: "/Readme.md",
          format: "markdown",
          revision: 1,
          dirty: false,
          plaintext_bytes: 40,
          plaintext_sha256: "abc",
          opened_at: "2026-01-01T00:00:00Z",
          modified_at: "2026-01-01T00:00:00Z",
          runtime: {
            backend_kind: "embedded",
            health: "healthy",
            external_network_disabled: true,
            disk_persistence_disabled: true,
            restart_count: 0,
            max_restarts: 3,
            active_editor_sessions: 1,
            detail: "ok",
          },
          content: {
            format: "markdown",
            text: "# Root Landing\nSee [[Missing Page]] for details.\n",
          },
        },
      },
      tree,
      "sess-dirty",
    );

    // Edit the Readme.md landing page so `isDirty === true` (while `requiresPromotion === false`).
    const textarea = findAll(
      controller.getElement(),
      (n) => n.tagName === "TEXTAREA",
    )[0];
    assert.ok(textarea);
    textarea.value = "# Subfolder Landing\nUnsaved edits + [[Missing Page]]\n";
    textarea.dispatchEvent({ type: "input" });

    const assertUnsavedConfirmGuard = (triggerFn, label) => {
      triggerFn();
      assert.ok(
        controller.getElement().textContent.includes("You have unsaved changes."),
        `${label} MUST show unsaved_confirm prompt before discarding edits`,
      );
      assert.equal(
        findAll(
          controller.getElement(),
          (n) => n.tagName === "INPUT" && n.name === "wiki_new_page_title",
        ).length,
        0,
        `${label} MUST NOT render create_page form before user confirms`,
      );

      // Clicking Cancel dismisses prompt and preserves unsaved edits!
      const cancelBtn = findAll(
        controller.getElement(),
        (n) => n.tagName === "BUTTON" && n.textContent === "Cancel",
      )[0];
      assert.ok(cancelBtn, `${label} must provide Cancel button`);
      cancelBtn.click();
      assert.equal(
        controller.getElement().textContent.includes("You have unsaved changes."),
        false,
      );
      assert.ok(
        textarea.value.includes("Unsaved edits"),
        `${label} Cancel must preserve unsaved edits`,
      );

      // Triggering again and clicking Discard & Navigate opens the create form!
      triggerFn();
      const discardBtn = findAll(
        controller.getElement(),
        (n) => n.tagName === "BUTTON" && n.textContent === "Discard & Continue",
      )[0];
      assert.ok(discardBtn, `${label} must provide Discard & Navigate button`);
      discardBtn.click();
      const titleInput = findAll(
        controller.getElement(),
        (n) => n.tagName === "INPUT" && n.name === "wiki_new_page_title",
      )[0];
      assert.ok(
        titleInput,
        `${label} must open create_page form after Discard & Navigate`,
      );
      // Dismiss create form via Cancel so next trigger starts clean.
      const cancelCreateBtn = findAll(
        controller.getElement(),
        (n) => n.tagName === "BUTTON" && n.textContent === "Cancel",
      )[0];
      cancelCreateBtn.click();
    };

    // Case A: `+ New Page`
    assertUnsavedConfirmGuard(() => {
      const btn = findAll(
        controller.getElement(),
        (n) => n.tagName === "BUTTON" && n.textContent === "+ New Page",
      )[0];
      assert.ok(btn);
      btn.click();
    }, "+ New Page");

    // Case B: `+ New Subpage` on a `Readme.md` landing page (`requiresPromotion === false`)
    assertUnsavedConfirmGuard(() => {
      const btn = findAll(
        controller.getElement(),
        (n) => n.tagName === "BUTTON" && n.textContent === "+ New Subpage",
      )[0];
      assert.ok(btn);
      btn.click();
    }, "+ New Subpage on Readme.md");

    // Case C: clicking an unresolved `[[Missing Page]]` wikilink in the preview pane
    assertUnsavedConfirmGuard(() => {
      const linkBtn = findAll(
        controller.getElement(),
        (n) =>
          n.tagName === "BUTTON" &&
          n.className.includes("wiki-wikilink-btn") &&
          n.textContent.includes("Missing Page"),
      )[0];
      assert.ok(linkBtn, "unresolved wikilink button must be rendered");
      linkBtn.click();
    }, "unresolved [[wikilink]]");
  });
});

test("[CLEANUP 3] MarkdownWikiController renders strictly 1 red Close button in editable mode (header Close only, 0 Close buttons in .wiki-save-controls-host)", async () => {
  await withMockDom(async () => {
    const tree = makeSampleWorkspaceTree("editable");
    const requestedCloseIds = [];

    const controller = new MarkdownWikiController({
      getDeviceId: () => "dev-wiki-cleanup3",
      onRequestCloseTab: (docId) => {
        requestedCloseIds.push(docId);
      },
      ipc: {
        editorApplyEdit: async () => ({}),
        editorSaveDocument: async () => ({}),
        editorIoCloseDocument: async () => ({}),
        openViewOnlyDescriptor: async () => ({}),
        fetchViewOnlyPayload: async () => new Uint8Array(),
        closeViewOnlyDocument: async () => ({}),
        wikiCreatePage: async () => ({}),
        wikiCreateSubpage: async () => ({}),
      },
    });

    controller.openEditableBuffer(
      {
        document: {
          document_session_id: "doc-wiki-cleanup3",
          workspace_id: tree.workspace_id,
          resource_id: "res_root_readme",
          opaque_blob_id: "blob_res_root_readme",
          key_version: 1,
          cipher_suite: "aes-256-gcm",
          claim_id: "claim-c3",
          server_key_id: "kid-1",
          access_mode: "editable",
          watermark_required: false,
          original_filename: "Readme.md",
          virtual_path: "/Readme.md",
          mime_hint: "text/markdown",
          document_version: 1,
          plaintext_bytes: 28,
          plaintext_sha256: "abc",
          created_at: "2026-01-01T00:00:00Z",
          modified_at: "2026-01-01T00:00:00Z",
          claim_expires_at: "2099-01-01T00:00:00Z",
        },
        buffer: {
          document_session_id: "doc-wiki-cleanup3",
          workspace_id: tree.workspace_id,
          resource_id: "res_root_readme",
          original_filename: "Readme.md",
          virtual_path: "/Readme.md",
          format: "markdown",
          revision: 1,
          dirty: false,
          plaintext_bytes: 28,
          plaintext_sha256: "abc",
          opened_at: "2026-01-01T00:00:00Z",
          modified_at: "2026-01-01T00:00:00Z",
          runtime: {
            backend_kind: "embedded",
            health: "healthy",
            external_network_disabled: true,
            disk_persistence_disabled: true,
            restart_count: 0,
            max_restarts: 3,
            active_editor_sessions: 1,
            detail: "ok",
          },
          content: {
            format: "markdown",
            text: "# Wiki Cleanup 3\nSingle close button.\n",
          },
        },
      },
      tree,
      "sess-c3",
    );

    const root = controller.getElement();
    const redCloseButtons = findAll(
      root,
      (n) =>
        n.tagName === "BUTTON" &&
        n.className.split(/\s+/).includes("btn-danger") &&
        /close/i.test(n.textContent),
    );
    assert.equal(
      redCloseButtons.length,
      1,
      "Editable MarkdownWikiController must render strictly 1 red Close button (in header)",
    );
    assert.equal(redCloseButtons[0].textContent.trim(), "Close");

    const saveHost = findAll(root, (n) =>
      n.className.split(/\s+/).includes("wiki-save-controls-host"),
    )[0];
    assert.ok(saveHost, ".wiki-save-controls-host must exist in editable mode");
    assert.equal(
      findAll(saveHost, (n) => n.getAttribute("data-editor-action") === "close").length,
      0,
      ".wiki-save-controls-host must contain 0 Close buttons",
    );
    assert.equal(
      findAll(saveHost, (n) => n.getAttribute("data-editor-action") === "save").length,
      1,
      ".wiki-save-controls-host must keep Save button",
    );
    assert.equal(
      findAll(saveHost, (n) => n.getAttribute("data-editor-action") === "save-rotate").length,
      1,
      ".wiki-save-controls-host must keep Save & Rotate Key button",
    );

    // Clicking the single header Close button must route through onRequestCloseTab.
    redCloseButtons[0].click();
    assert.deepEqual(requestedCloseIds, ["doc-wiki-cleanup3"]);
  });
});



