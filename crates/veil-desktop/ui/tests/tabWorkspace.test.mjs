import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  classifyTabWorkspaceShortcut,
  computeSplitRatioFromPointer,
  deriveTabIconKind,
  FILES_TAB_ID,
  isReservedTabWorkspaceShortcutKey,
  snapSplitRatioPercent,
  SPLIT_RATIO_STEPS,
  splitRatioClassFor,
  TabWorkspaceManager,
} from "../src/tabWorkspace.ts";
import { PrintAndDlpCoordinator } from "../src/viewerDlp.ts";
import { EditorSaveControlsController } from "../src/editorSaveControls.ts";
import { EditorViewportController } from "../src/editorViewport.ts";
import { LokEditorController } from "../src/lokCanvas.ts";
import { MarkdownWikiController } from "../src/markdownWiki.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_ROOT = path.resolve(__dirname, "..");
const DESKTOP_ROOT = path.resolve(UI_ROOT, "..");

// ---------------------------------------------------------------------------
// Minimal Pure-DOM Harness for Node 22 `--experimental-strip-types`
// ---------------------------------------------------------------------------

class FakeClassList {
  constructor(owner) {
    this.owner = owner;
    this.set = new Set();
  }
  _syncFromString(str) {
    this.set.clear();
    for (const token of String(str || "").split(/\s+/)) {
      if (token) this.set.add(token);
    }
  }
  _toString() {
    return Array.from(this.set).join(" ");
  }
  add(...tokens) {
    for (const t of tokens) if (t) this.set.add(t);
  }
  remove(...tokens) {
    for (const t of tokens) this.set.delete(t);
  }
  toggle(token, force) {
    if (force === undefined) {
      if (this.set.has(token)) {
        this.set.delete(token);
        return false;
      }
      this.set.add(token);
      return true;
    }
    if (force) {
      this.set.add(token);
      return true;
    }
    this.set.delete(token);
    return false;
  }
  contains(token) {
    return this.set.has(token);
  }
}

class FakeElement {
  constructor(tagName) {
    this.tagName = tagName.toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attributes = new Map();
    this.listeners = new Map();
    this.classList = new FakeClassList(this);
    this._textContent = "";
    this.value = "";
    this.type = "";
    this.disabled = false;
    this.title = "";
    this.placeholder = "";
    this.id = "";
    this.isContentEditable = false;
    this._rect = { left: 0, top: 0, width: 1000, height: 600 };
  }
  get className() {
    return this.classList._toString();
  }
  set className(val) {
    this.classList._syncFromString(val);
  }
  get textContent() {
    if (this.children.length === 0) return this._textContent;
    return this._textContent + this.children.map((c) => c.textContent).join("");
  }
  set textContent(val) {
    this._textContent = String(val ?? "");
    this.children = [];
  }
  setAttribute(name, value) {
    const str = String(value);
    this.attributes.set(name, str);
    if (name === "class") this.className = str;
    if (name === "id") this.id = str;
  }
  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }
  appendChild(child) {
    if (child.parentNode && child.parentNode !== this) {
      child.parentNode.removeChild(child);
    }
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx !== -1) {
      this.children.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }
  remove() {
    if (this.parentNode) {
      this.parentNode.removeChild(this);
    }
  }
  replaceChildren(...nodes) {
    for (const c of this.children) c.parentNode = null;
    this.children = [];
    for (const n of nodes) this.appendChild(n);
  }
  contains(other) {
    if (other === this) return true;
    for (const c of this.children) {
      if (c.contains(other)) return true;
    }
    return false;
  }
  closest(selector) {
    let cur = this;
    while (cur) {
      if (matchesSimpleSelector(cur, selector)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  querySelector(selector) {
    for (const c of this.children) {
      if (matchesSimpleSelector(c, selector)) return c;
      const deep = c.querySelector(selector);
      if (deep) return deep;
    }
    return null;
  }
  querySelectorAll(selector) {
    const out = [];
    const walk = (node) => {
      for (const c of node.children) {
        if (matchesSimpleSelector(c, selector)) out.push(c);
        walk(c);
      }
    };
    walk(this);
    return out;
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(fn);
  }
  removeEventListener(type, fn) {
    this.listeners.get(type)?.delete(fn);
  }
  dispatchEvent(evt) {
    const eventObj = {
      defaultPrevented: false,
      propagationStopped: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      stopPropagation() {
        this.propagationStopped = true;
      },
      stopImmediatePropagation() {
        this.propagationStopped = true;
      },
      target: this,
      ...evt,
    };
    for (const fn of Array.from(this.listeners.get(eventObj.type) ?? [])) {
      fn(eventObj);
    }
    return eventObj;
  }
  click() {
    return this.dispatchEvent({ type: "click", button: 0 });
  }
  getBoundingClientRect() {
    return this._rect;
  }
}

function matchesSimpleSelector(el, selector) {
  if (selector.startsWith(".")) {
    return el.classList.contains(selector.slice(1));
  }
  if (selector.startsWith("#")) {
    return el.id === selector.slice(1);
  }
  const attrMatch = selector.match(/^\[([^=\]]+)(?:="([^"]*)")?\]$/);
  if (attrMatch) {
    const [, attr, expected] = attrMatch;
    if (!el.attributes.has(attr)) return false;
    return expected === undefined ? true : el.attributes.get(attr) === expected;
  }
  return el.tagName.toLowerCase() === selector.toLowerCase();
}

function installFakeDom() {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const winListeners = new Map();
  const docListeners = new Map();

  const fakeDocument = {
    createElement: (tag) => new FakeElement(tag),
    createElementNS: (_ns, tag) => new FakeElement(tag),
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, new Set());
      docListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      docListeners.get(type)?.delete(fn);
    },
    dispatchEvent(evt) {
      for (const fn of Array.from(docListeners.get(evt.type) ?? [])) fn(evt);
    },
  };

  let printCount = 0;
  const originalPrint = () => {
    printCount += 1;
  };
  const fakeWindow = {
    print: originalPrint,
    getOriginalPrintCalls: () => printCount,
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, new Set());
      winListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      winListeners.get(type)?.delete(fn);
    },
    dispatchEvent(evt) {
      for (const fn of Array.from(winListeners.get(evt.type) ?? [])) fn(evt);
    },
  };

  globalThis.document = fakeDocument;
  globalThis.window = fakeWindow;

  return {
    fakeDocument,
    fakeWindow,
    originalPrint,
    restore() {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
    },
  };
}

function makeTabDesc(id, filename, overrides = {}) {
  return {
    tabId: id,
    documentSessionId: id,
    workspaceId: "ws-1",
    resourceId: `res-${id}`,
    filename,
    virtualPath: `/Docs/${filename}`,
    mimeHint: filename.endsWith(".pdf") ? "application/pdf" : "text/markdown",
    iconKind: deriveTabIconKind(filename),
    kind: filename.endsWith(".pdf") ? "viewer" : "wiki",
    accessMode: filename.endsWith(".pdf") ? "view_only" : "editable",
    dirty: false,
    zoom: 1.0,
    statusSummary: "Ready",
    watermarkVerified: true,
    tamperLocked: false,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// 1. Pinned Files Tab, Multi-Tab Open, Deduplication, Switching & DOM Persistence
// ---------------------------------------------------------------------------

test("Pinned Files tab cannot be closed and multi-tab open deduplicates without destroying pane DOM", async () => {
  const dom = installFakeDom();
  try {
    const closedIds = [];
    const manager = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: (id) => {
        closedIds.push(id);
      },
    });

    assert.equal(manager.getActiveTabId(), FILES_TAB_ID);
    assert.equal(manager.isFilesTabActive(), true);

    // Attempting to close pinned Files tab is a safe no-op
    assert.equal(await manager.requestCloseTab(FILES_TAB_ID), "ignored");
    assert.equal(closedIds.length, 0);

    const barEmpty = manager.renderTabBar();
    const filesTabBtn = barEmpty.querySelector('[data-tab-id="files"]');
    assert.ok(filesTabBtn, "pinned Files tab must exist");
    assert.equal(filesTabBtn.getAttribute("data-tab-pinned"), "true");
    assert.equal(
      filesTabBtn.querySelector(".tab-close-btn"),
      null,
      "pinned Files tab must not render a close button",
    );

    // Open 2 distinct documents (DOCX + PDF)
    const descA = makeTabDesc("doc-a", "Q4_Plan.docx", { kind: "lok" });
    const bodyA = new FakeElement("div");
    const draftMarkerA = new FakeElement("input");
    draftMarkerA.value = "unsaved-local-draft";
    bodyA.appendChild(draftMarkerA);
    const refsA = manager.createDocumentTabPane(descA, bodyA);
    const resA = manager.openOrFocusTab(descA, refsA.paneEl);
    assert.equal(resA.created, true);
    assert.equal(manager.getActiveTabId(), "doc-a");

    const descB = makeTabDesc("doc-b", "BoardPacket.pdf", { kind: "viewer" });
    const bodyB = new FakeElement("div");
    const refsB = manager.createDocumentTabPane(descB, bodyB);
    const resB = manager.openOrFocusTab(descB, refsB.paneEl);
    assert.equal(resB.created, true);
    assert.equal(manager.getActiveTabId(), "doc-b");
    assert.equal(manager.getTabs().length, 2);

    // Re-opening same (workspaceId, resourceId) deduplicates and activates existing tab
    const dupDesc = makeTabDesc("doc-a-dup", "Q4_Plan.docx", {
      resourceId: descA.resourceId,
    });
    const dupRes = manager.openOrFocusTab(dupDesc, new FakeElement("div"));
    assert.equal(dupRes.created, false);
    assert.equal(dupRes.tabId, "doc-a");
    assert.equal(manager.getTabs().length, 2);
    assert.equal(manager.getActiveTabId(), "doc-a");

    // Mount stage and switch back & forth: pane DOM nodes & inputs survive intact!
    const stage = new FakeElement("div");
    manager.syncDocumentStageDom(stage);
    assert.equal(refsA.paneEl.parentNode.classList.contains("doc-split-primary"), true);
    assert.equal(refsB.paneEl.parentNode.classList.contains("doc-tab-hidden-pool"), true);

    manager.activateTab("doc-b");
    manager.syncDocumentStageDom(stage);
    assert.equal(refsB.paneEl.parentNode.classList.contains("doc-split-primary"), true);
    assert.equal(refsA.paneEl.parentNode.classList.contains("doc-tab-hidden-pool"), true);
    assert.equal(
      draftMarkerA.value,
      "unsaved-local-draft",
      "switching away from tab A MUST preserve its DOM node and live input state",
    );

    // Cycling tabs wraps cleanly: Files -> doc-a -> doc-b -> Files
    manager.activateTab(FILES_TAB_ID);
    assert.equal(manager.cycleTab(1), "doc-a");
    assert.equal(manager.cycleTab(1), "doc-b");
    assert.equal(manager.cycleTab(1), FILES_TAB_ID);
    assert.equal(manager.cycleTab(-1), "doc-b");
  } finally {
    dom.restore();
  }
});

// ---------------------------------------------------------------------------
// 2. Dirty Close Confirmation (Save / Discard / Cancel / Save Failure / Window Close)
// ---------------------------------------------------------------------------

test("Dirty tab close prompts Save / Discard / Cancel and preserves tab if save fails", async () => {
  const dom = installFakeDom();
  try {
    let saveShouldSucceed = false;
    const savedIds = [];
    const closedIds = [];
    let windowCloseApproved = false;

    const manager = new TabWorkspaceManager({
      onStateChanged: () => {},
      onSaveTab: async (id) => {
        savedIds.push(id);
        if (saveShouldSucceed) {
          manager.updateTabMeta(id, { dirty: false });
          return true;
        }
        return false;
      },
      onCloseTabConfirmed: (id) => {
        closedIds.push(id);
      },
      onWindowCloseApproved: () => {
        windowCloseApproved = true;
      },
    });

    const descA = makeTabDesc("doc-a", "Memo.md");
    const refsA = manager.createDocumentTabPane(descA, new FakeElement("div"));
    manager.openOrFocusTab(descA, refsA.paneEl);

    const descB = makeTabDesc("doc-b", "Notes.md");
    const refsB = manager.createDocumentTabPane(descB, new FakeElement("div"));
    manager.openOrFocusTab(descB, refsB.paneEl);

    // Mark doc-a dirty and verify dirty dot appears in tab bar & header badge
    manager.updateTabMeta("doc-a", { dirty: true });
    const bar = manager.renderTabBar();
    const tabABtn = bar.querySelector('[data-tab-id="doc-a"]');
    assert.equal(tabABtn.getAttribute("data-tab-dirty"), "true");
    assert.ok(tabABtn.querySelector(".tab-dirty-dot"), "dirty tab must show unsaved dot");
    assert.equal(refsA.dirtyBadgeEl.textContent, "Unsaved changes");

    // Clean tab doc-b closes immediately without prompt
    assert.equal(await manager.requestCloseTab("doc-b"), "closed");
    assert.deepEqual(closedIds, ["doc-b"]);

    // Dirty tab doc-a triggers prompt
    assert.equal(await manager.requestCloseTab("doc-a"), "prompted");
    assert.equal(manager.hasPendingDirtyClosePrompt(), true);
    const modal = manager.renderDirtyCloseModal();
    assert.ok(modal, "dirty close modal must render");
    assert.ok(modal.textContent.includes("Save changes to ‘Memo.md’?"));

    // Cancel dismisses prompt and keeps tab open
    await manager.resolveDirtyClosePrompt("cancel");
    assert.equal(manager.hasPendingDirtyClosePrompt(), false);
    assert.equal(manager.getTabs().length, 1);

    // Save failure keeps tab open and shows inline error (no silent discard!)
    await manager.requestCloseTab("doc-a");
    saveShouldSucceed = false;
    const failedSaveRes = await manager.resolveDirtyClosePrompt("save");
    assert.equal(failedSaveRes, false);
    assert.equal(manager.getTabs().length, 1);
    assert.ok(manager.getDirtyClosePrompt()?.error?.includes("Could not save"));

    // Retry Save with success -> saves then closes tab!
    saveShouldSucceed = true;
    const okSaveRes = await manager.resolveDirtyClosePrompt("save");
    assert.equal(okSaveRes, true);
    assert.deepEqual(savedIds, ["doc-a", "doc-a"]);
    assert.deepEqual(closedIds, ["doc-b", "doc-a"]);
    assert.equal(manager.getTabs().length, 0);
    assert.equal(manager.getActiveTabId(), FILES_TAB_ID);

    // Dirty window-close flow: prompts Save All / Discard & Close / Cancel
    const descC = makeTabDesc("doc-c", "Budget.xlsx", { kind: "lok", dirty: true });
    const refsC = manager.createDocumentTabPane(descC, new FakeElement("div"));
    manager.openOrFocusTab(descC, refsC.paneEl);
    assert.equal(manager.requestWindowClose(), false);
    assert.equal(manager.getDirtyClosePrompt()?.kind, "window_close");
    await manager.resolveDirtyClosePrompt("discard");
    assert.equal(windowCloseApproved, true);
  } finally {
    dom.restore();
  }
});

// ---------------------------------------------------------------------------
// 3. Full-Screen Focus Mode & Global Purge Teardown
// ---------------------------------------------------------------------------

test("Full-Screen Focus Mode toggles cleanly, syncs native fullscreen hook, and exits on purge or Files switch", () => {
  const dom = installFakeDom();
  try {
    const focusTransitions = [];
    const manager = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
      onFocusModeChanged: (enabled) => {
        focusTransitions.push(enabled);
      },
    });

    // Cannot enter Focus Mode on Files tab
    assert.equal(manager.toggleFocusMode(), false);
    assert.deepEqual(focusTransitions, []);

    const descA = makeTabDesc("doc-a", "Contract.docx", { kind: "lok" });
    const refsA = manager.createDocumentTabPane(descA, new FakeElement("div"));
    manager.openOrFocusTab(descA, refsA.paneEl);

    assert.equal(manager.toggleFocusMode(), true);
    assert.equal(manager.isFocusMode(), true);
    assert.deepEqual(focusTransitions, [true]);
    assert.ok(
      refsA.focusBtn.textContent.includes("Exit Focus"),
      "Focus button must clearly label Exit Focus when active",
    );

    // Switching to Files tab automatically exits Focus Mode
    manager.activateTab(FILES_TAB_ID);
    assert.equal(manager.isFocusMode(), false);
    assert.deepEqual(focusTransitions, [true, false]);

    // Re-enter Focus Mode, then global purge tears down tabs + exits Focus Mode
    manager.activateTab("doc-a");
    manager.setFocusMode(true);
    assert.equal(manager.isFocusMode(), true);
    manager.purgeAllForGlobalTeardown();
    assert.equal(manager.isFocusMode(), false);
    assert.equal(manager.getTabs().length, 0);
    assert.equal(manager.getActiveTabId(), FILES_TAB_ID);
    assert.deepEqual(focusTransitions, [true, false, true, false]);
  } finally {
    dom.restore();
  }
});

// ---------------------------------------------------------------------------
// 4. Split View & Zero-Inline-Style Static Ratio Snapping
// ---------------------------------------------------------------------------

test("Split View manages 2 side-by-side panes, snaps divider to static CSS ratio classes, and collapses on close", async () => {
  const dom = installFakeDom();
  try {
    const visibleSnapshots = [];
    const manager = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
      onVisiblePanesChanged: (ids) => {
        visibleSnapshots.push(ids);
      },
    });

    // Pure ratio snapping helpers
    assert.equal(snapSplitRatioPercent(12), 30);
    assert.equal(snapSplitRatioPercent(95), 70);
    assert.equal(snapSplitRatioPercent(48), 50);
    assert.equal(snapSplitRatioPercent(63), 65);
    assert.equal(computeSplitRatioFromPointer(360, 0, 1000), 35);
    assert.equal(splitRatioClassFor(40), "split-ratio-40");

    const descA = makeTabDesc("doc-a", "Spec.md");
    const refsA = manager.createDocumentTabPane(descA, new FakeElement("div"));
    manager.openOrFocusTab(descA, refsA.paneEl);

    const descB = makeTabDesc("doc-b", "Diagram.pdf");
    const refsB = manager.createDocumentTabPane(descB, new FakeElement("div"));
    manager.openOrFocusTab(descB, refsB.paneEl, { openToSide: true });

    assert.equal(manager.isSplitViewActive(), true);
    assert.deepEqual(manager.getVisibleDocumentTabIds(), ["doc-a", "doc-b"]);

    const stage = new FakeElement("div");
    manager.syncDocumentStageDom(stage);
    const splitContainer = stage.querySelector(".doc-split-container");
    const divider = stage.querySelector('[data-split-divider="true"]');
    assert.ok(splitContainer.classList.contains("doc-split-active"));
    assert.ok(splitContainer.classList.contains("split-ratio-50"));

    // Keyboard stepping updates static CSS ratio class without inline styles
    divider.dispatchEvent({ type: "keydown", key: "ArrowRight" });
    assert.equal(manager.getSplitRatioPercent(), 55);
    assert.ok(splitContainer.classList.contains("split-ratio-55"));
    assert.equal(splitContainer.classList.contains("split-ratio-50"), false);

    divider.dispatchEvent({ type: "keydown", key: "Home" });
    assert.equal(manager.getSplitRatioPercent(), 50);
    assert.ok(splitContainer.classList.contains("split-ratio-50"));

    // Closing primary split tab promotes surviving secondary tab cleanly
    await manager.requestCloseTab("doc-a");
    assert.equal(manager.isSplitViewActive(), false);
    assert.equal(manager.getActiveTabId(), "doc-b");
    assert.deepEqual(manager.getVisibleDocumentTabIds(), ["doc-b"]);
    assert.ok(visibleSnapshots.length >= 2);
  } finally {
    dom.restore();
  }
});

// ---------------------------------------------------------------------------
// 5. Keyboard Shortcut Matrix
// ---------------------------------------------------------------------------

test("classifyTabWorkspaceShortcut handles all Wave 3 shortcuts and respects modal/lock state", () => {
  const base = {
    ctrlKey: true,
    metaKey: false,
    shiftKey: false,
    altKey: false,
    workspaceUnlocked: true,
    modalOpen: false,
    activeTabId: "doc-a",
    focusMode: false,
    lokCanvasHasFocus: false,
  };

  assert.equal(classifyTabWorkspaceShortcut({ ...base, key: "w", code: "KeyW" }), "close_active_tab");
  assert.equal(
    classifyTabWorkspaceShortcut({ ...base, activeTabId: FILES_TAB_ID, key: "w", code: "KeyW" }),
    null,
    "Ctrl+W must be a safe no-op on pinned Files tab",
  );
  assert.equal(classifyTabWorkspaceShortcut({ ...base, key: "Tab", code: "Tab" }), "next_tab");
  assert.equal(
    classifyTabWorkspaceShortcut({ ...base, shiftKey: true, key: "Tab", code: "Tab" }),
    "prev_tab",
  );
  assert.equal(classifyTabWorkspaceShortcut({ ...base, key: "1", code: "Digit1" }), "jump_files_tab");
  assert.equal(
    classifyTabWorkspaceShortcut({ ...base, ctrlKey: false, key: "F11", code: "F11" }),
    "toggle_focus_mode",
  );
  assert.equal(
    classifyTabWorkspaceShortcut({ ...base, shiftKey: true, key: "F", code: "KeyF" }),
    "toggle_focus_mode",
  );
  assert.equal(
    classifyTabWorkspaceShortcut({ ...base, modalOpen: true, key: "w", code: "KeyW" }),
    null,
    "shortcuts must be suppressed while a modal is open",
  );
  assert.equal(
    classifyTabWorkspaceShortcut({ ...base, workspaceUnlocked: false, key: "1", code: "Digit1" }),
    null,
  );
});

// ---------------------------------------------------------------------------
// 6. Reference-Counted Print & View-Only DLP Coordinator (Split View Isolation)
// ---------------------------------------------------------------------------

test("PrintAndDlpCoordinator refcounts window.print across N tabs and isolates Split View PDF + Editable panes", () => {
  const dom = installFakeDom();
  try {
    const coord = new PrintAndDlpCoordinator(dom.fakeDocument, dom.fakeWindow);
    const pdfPane = new FakeElement("div");
    pdfPane.setAttribute("data-tab-access-mode", "view_only");
    const pdfCanvas = new FakeElement("canvas");
    pdfPane.appendChild(pdfCanvas);

    const editablePane = new FakeElement("div");
    editablePane.setAttribute("data-tab-access-mode", "editable");
    const editableArea = new FakeElement("textarea");
    editablePane.appendChild(editableArea);

    let pdfPrintPurges = 0;
    let lokPrintPurges = 0;
    const blockedPdfActions = [];

    const pdfLease = coord.acquireViewOnlyDlpGuard({
      viewerRoot: pdfPane,
      devtoolsDisabled: true,
      isActivePane: () => false,
      onBlockedAction: (a) => blockedPdfActions.push(a),
      onBeforePrint: () => {
        pdfPrintPurges += 1;
      },
    });
    const lokLease = coord.acquirePrintGuard({
      onBeforePrint: () => {
        lokPrintPurges += 1;
      },
    });

    assert.equal(coord.getPrintLeaseCount(), 2);
    assert.notEqual(dom.fakeWindow.print, dom.originalPrint);

    // Split View: Ctrl+C on PDF pane is blocked, while Ctrl+S / Ctrl+C on Editable sibling pane is NOT blocked
    const pdfCopyEvt = {
      type: "keydown",
      key: "c",
      code: "KeyC",
      ctrlKey: true,
      metaKey: false,
      shiftKey: false,
      altKey: false,
      target: pdfCanvas,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
    };
    dom.fakeWindow.dispatchEvent(pdfCopyEvt);
    assert.equal(pdfCopyEvt.defaultPrevented, true);
    assert.ok(blockedPdfActions.includes("clipboard_copy"));

    const editSaveEvt = {
      type: "keydown",
      key: "s",
      code: "KeyS",
      ctrlKey: true,
      metaKey: false,
      shiftKey: false,
      altKey: false,
      target: editableArea,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
    };
    dom.fakeWindow.dispatchEvent(editSaveEvt);
    assert.equal(
      editSaveEvt.defaultPrevented,
      false,
      "View-only sibling DLP MUST NOT block Ctrl+S in editable Split View pane",
    );

    // Programmatic window.print() triggers BOTH leases and never invokes originalPrint
    dom.fakeWindow.print();
    assert.equal(pdfPrintPurges, 1);
    assert.equal(lokPrintPurges, 1);
    assert.equal(dom.fakeWindow.getOriginalPrintCalls(), 0);

    // Releasing Tab 1 keeps window.print blocked for Tab 2!
    pdfLease.release();
    assert.equal(coord.getPrintLeaseCount(), 1);
    assert.notEqual(dom.fakeWindow.print, dom.originalPrint);
    dom.fakeWindow.print();
    assert.equal(lokPrintPurges, 2);
    assert.equal(dom.fakeWindow.getOriginalPrintCalls(), 0);

    // Releasing last tab restores original window.print cleanly
    lokLease.release();
    assert.equal(coord.getPrintLeaseCount(), 0);
    assert.equal(dom.fakeWindow.print, dom.originalPrint);
    dom.fakeWindow.print();
    assert.equal(dom.fakeWindow.getOriginalPrintCalls(), 1);
  } finally {
    dom.restore();
  }
});

// ---------------------------------------------------------------------------
// 7. EditorViewportController & EditorSaveControlsController Instance Isolation
// ---------------------------------------------------------------------------

test("Multiple EditorViewportController instances maintain isolated save controls and document state", () => {
  const c1 = new EditorSaveControlsController();
  const c2 = new EditorSaveControlsController();
  c1.syncDocument("doc-1");
  c2.syncDocument("doc-2");
  c1.wipe();
  assert.equal(c1.isBusy(), false);
  assert.equal(c2.isBusy(), false);

  const v1 = new EditorViewportController(c1);
  const v2 = new EditorViewportController(c2);
  assert.notEqual(v1.getSaveControls(), v2.getSaveControls());
  assert.equal(v1.getActiveDocumentId(), null);
  assert.equal(v2.getActiveDocumentId(), null);
});

// ---------------------------------------------------------------------------
// 8. Static CSP, Design-System, Wiring & Frozen-Config Audit
// ---------------------------------------------------------------------------

test("Static CSP, semantic CSS token, main.ts multi-tab wiring, and frozen security config audit", () => {
  const tabTsRaw = fs
    .readFileSync(path.join(UI_ROOT, "src", "tabWorkspace.ts"), "utf8")
    .replace(/\r\n/g, "\n");
  const tabTs = tabTsRaw
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/.*$/gm, "");
  const tabCss = fs
    .readFileSync(path.join(UI_ROOT, "src", "tabWorkspace.css"), "utf8")
    .replace(/\r\n/g, "\n");
  const mainTs = fs
    .readFileSync(path.join(UI_ROOT, "src", "main.ts"), "utf8")
    .replace(/\r\n/g, "\n");

  // tabWorkspace.ts must be 100% CSP-safe and zero-.css-import
  const forbiddenInTabTs = [
    /\.css["']/,
    /innerHTML/,
    /outerHTML/,
    /insertAdjacentHTML/,
    /\.style\./,
    /setAttribute\(\s*["']style["']/,
    /createElement\(\s*["']style["']/,
    /localStorage/,
    /sessionStorage/,
    /window\.prompt/,
    /Date\.now\(/,
    /\bfetch\s*\(/,
    /createObjectURL/,
    /type\s*=\s*["']password["']/,
  ];
  for (const rx of forbiddenInTabTs) {
    assert.equal(
      rx.test(tabTs),
      false,
      `tabWorkspace.ts must not match forbidden pattern ${rx}`,
    );
  }

  // tabWorkspace.css must use ONLY var(--...) tokens (zero bare hex/rgb/rgba)
  const cssWithoutComments = tabCss.replace(/\/\*[\s\S]*?\*\//g, "");
  assert.equal(
    /#[0-9a-fA-F]{3,8}\b/.test(cssWithoutComments),
    false,
    "tabWorkspace.css must not contain bare hex color literals",
  );
  assert.equal(
    /\brgba?\s*\(/.test(cssWithoutComments),
    false,
    "tabWorkspace.css must not contain bare rgb()/rgba() literals",
  );
  for (const step of SPLIT_RATIO_STEPS) {
    assert.ok(
      cssWithoutComments.includes(`.split-ratio-${step}`),
      `tabWorkspace.css must define .split-ratio-${step}`,
    );
  }
  assert.ok(
    cssWithoutComments.includes(".veil-focus-mode"),
    "tabWorkspace.css must define .veil-focus-mode",
  );
  assert.ok(
    cssWithoutComments.includes("@media print"),
    "tabWorkspace.css must suppress document tabs under @media print",
  );

  // main.ts Wave 3 wiring checks (including persistent shell & in-flight open dedup)
  assert.ok(mainTs.includes('import "./tabWorkspace.css";'));
  assert.ok(mainTs.includes("setWindowFullscreen"));
  assert.ok(mainTs.includes("new TabWorkspaceManager("));
  assert.ok(mainTs.includes("close_previous_sessions: false"));
  assert.ok(mainTs.includes("close_previous_editor_sessions: false"));
  assert.ok(mainTs.includes("getSharedPrintAndDlpCoordinator"));
  const shareModalTs = fs.readFileSync(
    path.join(UI_ROOT, "src", "shareModal.ts"),
    "utf8",
  );
  assert.ok(
    shareModalTs.includes("requiresStepUp: true"),
    "shareModal.ts must enforce fresh TOTP step-up via requiresStepUp: true",
  );
  assert.ok(
    mainTs.includes("new ShareModalController("),
    "main.ts must wire ShareModalController for document sharing",
  );
  const legacyShareStubRe = new RegExp(
    `Verified \\u2014 sharing${" "}controls|sharing${" "}controls${" "}for`,
  );
  assert.equal(
    legacyShareStubRe.test(mainTs),
    false,
    "main.ts must not retain the placeholder sharing toast",
  );
  assert.ok(
    mainTs.includes("persistentWorkspaceShell"),
    "main.ts must mount a persistent authenticated shell without detaching #veil-doc-workspace-pane on routine renders",
  );
  assert.ok(
    mainTs.includes("inFlightDocumentOpens"),
    "main.ts must deduplicate concurrent in-flight document opens",
  );
  assert.equal(
    /Veil Office Suite/.test(mainTs),
    false,
    "main.ts must not reintroduce technical Veil Office Suite branding",
  );
  assert.equal(
    /LibreOfficeKit runtime is unavailable/.test(mainTs),
    false,
    "main.ts must not expose LibreOfficeKit engineering jargon in user-facing toasts",
  );

  // Frozen desktop capability must NOT grant core:window:* permissions
  const capJson = fs
    .readFileSync(
      path.join(DESKTOP_ROOT, "capabilities", "desktop-core.json"),
      "utf8",
    )
    .replace(/\r\n/g, "\n");
  assert.equal(
    /core:window:/.test(capJson),
    false,
    "capabilities/desktop-core.json must remain frozen with zero core:window:* permissions",
  );
});

// ---------------------------------------------------------------------------
// 9. Iteration 2 Regression Tests (HIGH-1, HIGH-5, HIGH-6, MEDIUM-1, MEDIUM-3, MEDIUM-4)
// ---------------------------------------------------------------------------

test("[Wave 3 HIGH-1 & HIGH-6] updateTabMeta avoids unnecessary tab-bar churn on status updates and Find-in-Document only focuses match on Enter", () => {
  const dom = installFakeDom();
  try {
    let stateChanges = 0;
    const searchCalls = [];
    const mgr = new TabWorkspaceManager({
      onStateChanged: () => {
        stateChanges += 1;
      },
      onCloseTabConfirmed: () => {},
      onInDocSearch: (tabId, query, focusMatch) => {
        searchCalls.push({ tabId, query, focusMatch });
      },
    });

    const desc = makeTabDesc("doc-wiki-1", "Notes.md", {
      kind: "wiki",
      accessMode: "editable",
      watermarkVerified: false,
    });
    const refs = mgr.createDocumentTabPane(desc, document.createElement("div"));
    mgr.openOrFocusTab(desc, refs.paneEl);

    const beforeUpdates = stateChanges;
    // Updating statusSummary / zoom / watermarkVerified updates header in place WITHOUT firing onStateChanged
    assert.equal(
      mgr.updateTabMeta("doc-wiki-1", { statusSummary: "42 words · Markdown" }),
      true,
    );
    assert.equal(mgr.updateTabMeta("doc-wiki-1", { zoom: 1.25 }), true);
    assert.equal(
      mgr.updateTabMeta("doc-wiki-1", { watermarkVerified: true }),
      true,
    );
    assert.equal(
      stateChanges,
      beforeUpdates,
      "non-tab-bar metadata updates must NOT churn full tab-bar re-renders",
    );
    assert.equal(refs.statusTextEl.textContent, "42 words · Markdown");

    // Updating dirty or filename DOES notify onStateChanged so the tab strip updates
    assert.equal(mgr.updateTabMeta("doc-wiki-1", { dirty: true }), true);
    assert.equal(stateChanges, beforeUpdates + 1);
    assert.equal(mgr.updateTabMeta("doc-wiki-1", { filename: "Renamed.md" }), true);
    assert.equal(stateChanges, beforeUpdates + 2);

    // Find-in-Document: typing ("input") passes focusMatch=false; pressing Enter passes focusMatch=true
    refs.searchInputEl.value = "hello";
    refs.searchInputEl.dispatchEvent({ type: "input" });
    refs.searchInputEl.dispatchEvent({ type: "keydown", key: "Enter" });
    assert.deepEqual(searchCalls, [
      { tabId: "doc-wiki-1", query: "hello", focusMatch: false },
      { tabId: "doc-wiki-1", query: "hello", focusMatch: true },
    ]);
  } finally {
    dom.restore();
  }
});

test("[Wave 3 HIGH-5 & MEDIUM-1] Split View Ctrl+S is not blocked by unfocused sibling View-Only pane, and View-Only DLP allows right-click contextmenu on .veil-tab-bar", () => {
  const dom = installFakeDom();
  try {
    const mgr = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });

    const editDesc = makeTabDesc("doc-edit", "Report.md", {
      kind: "wiki",
      accessMode: "editable",
    });
    const pdfDesc = makeTabDesc("doc-pdf", "Board.pdf", {
      kind: "viewer",
      accessMode: "view_only",
    });
    const editRefs = mgr.createDocumentTabPane(editDesc, document.createElement("div"));
    const pdfViewerRoot = document.createElement("div");
    const pdfRefs = mgr.createDocumentTabPane(pdfDesc, pdfViewerRoot);

    mgr.openOrFocusTab(editDesc, editRefs.paneEl);
    mgr.openOrFocusTab(pdfDesc, pdfRefs.paneEl, { openToSide: true });

    // Focus the editable pane (primary) in Split View
    editRefs.paneEl.dispatchEvent({ type: "pointerdown" });
    assert.equal(mgr.getFocusedPaneTabId(), "doc-edit");

    const coord = new PrintAndDlpCoordinator(dom.fakeDocument, dom.fakeWindow);
    const blockedActions = [];
    const pdfLease = coord.acquireViewOnlyDlpGuard({
      viewerRoot: pdfViewerRoot,
      devtoolsDisabled: true,
      // Strict focus check matching main.ts:isTabPaneCurrentlyActive
      isActivePane: () =>
        !mgr.isFilesTabActive() && mgr.getFocusedPaneTabId() === "doc-pdf",
      onBlockedAction: (action) => blockedActions.push(action),
      onBeforePrint: () => {},
    });

    // 1. Body-level Ctrl+S while Editable pane is focused must NOT be blocked by unfocused PDF sibling
    const bodyTarget = document.createElement("div");
    let savePrevented = false;
    dom.fakeWindow.dispatchEvent({
      type: "keydown",
      key: "s",
      code: "KeyS",
      ctrlKey: true,
      metaKey: false,
      shiftKey: false,
      altKey: false,
      target: bodyTarget,
      preventDefault() {
        savePrevented = true;
      },
      stopImmediatePropagation() {},
    });
    assert.equal(
      savePrevented,
      false,
      "Ctrl+S meant for the focused Editable pane must NOT be blocked by unfocused View-Only sibling",
    );
    assert.deepEqual(blockedActions, []);

    // 2. Direct interaction inside the unfocused visible PDF pane IS still blocked
    let pdfCopyPrevented = false;
    dom.fakeWindow.dispatchEvent({
      type: "keydown",
      key: "c",
      code: "KeyC",
      ctrlKey: true,
      metaKey: false,
      shiftKey: false,
      altKey: false,
      target: pdfViewerRoot,
      preventDefault() {
        pdfCopyPrevented = true;
      },
      stopImmediatePropagation() {},
    });
    assert.equal(pdfCopyPrevented, true);
    assert.deepEqual(blockedActions, ["clipboard_copy"]);

    // 3. Switch focus to PDF tab: right-clicking a tab inside .veil-tab-bar MUST be allowed,
    //    while right-clicking inside pdfViewerRoot MUST remain blocked!
    pdfRefs.paneEl.dispatchEvent({ type: "pointerdown" });
    assert.equal(mgr.getFocusedPaneTabId(), "doc-pdf");

    const tabBar = mgr.renderTabBar();
    const tabBtn = tabBar.querySelector('[data-tab-id="doc-pdf"]');
    assert.ok(tabBtn, "tab bar must render tab button");

    let tabBarCtxPrevented = false;
    dom.fakeDocument.dispatchEvent({
      type: "contextmenu",
      target: tabBtn,
      preventDefault() {
        tabBarCtxPrevented = true;
      },
      stopImmediatePropagation() {},
    });
    assert.equal(
      tabBarCtxPrevented,
      false,
      "right-click contextmenu on .veil-tab-bar must NOT be swallowed by view-only DLP",
    );

    let viewerCtxPrevented = false;
    dom.fakeDocument.dispatchEvent({
      type: "contextmenu",
      target: pdfViewerRoot,
      preventDefault() {
        viewerCtxPrevented = true;
      },
      stopImmediatePropagation() {},
    });
    assert.equal(
      viewerCtxPrevented,
      true,
      "right-click contextmenu inside view-only viewerRoot must remain strictly blocked",
    );

    pdfLease.release();
  } finally {
    dom.restore();
  }
});

test("[Wave 3 MEDIUM-3] dirty-close modal recovers cleanly without deadlocking when onSaveTab rejects", async () => {
  const dom = installFakeDom();
  try {
    const closedIds = [];
    let shouldThrow = true;
    const mgr = new TabWorkspaceManager({
      onStateChanged: () => {},
      onSaveTab: async () => {
        if (shouldThrow) {
          throw new Error("simulated transport rejection");
        }
        return true;
      },
      onCloseTabConfirmed: (id) => {
        closedIds.push(id);
      },
    });

    const d1 = makeTabDesc("doc-throw-1", "Budget.xlsx", { dirty: true });
    mgr.openOrFocusTab(d1, mgr.createDocumentTabPane(d1, document.createElement("div")).paneEl);

    // 1. single_tab rejection must reset busy=false, show safe error, and allow Cancel/Discard/Retry
    assert.equal(await mgr.requestCloseTab("doc-throw-1"), "prompted");
    const saved1 = await mgr.resolveDirtyClosePrompt("save");
    assert.equal(saved1, false);
    const promptAfterSingleErr = mgr.getDirtyClosePrompt();
    assert.ok(promptAfterSingleErr, "prompt must remain open after save rejection");
    assert.equal(promptAfterSingleErr.busy, false, "prompt.busy MUST reset to false");
    assert.ok(promptAfterSingleErr.error, "safe error banner must be populated");

    // Cancel must still work (proving modal is NOT deadlocked)
    assert.equal(await mgr.resolveDirtyClosePrompt("cancel"), false);
    assert.equal(mgr.getDirtyClosePrompt(), null);
    assert.equal(mgr.getTabs().length, 1);

    // 2. window_close rejection must also reset busy=false and allow Cancel
    assert.equal(mgr.requestWindowClose(), false);
    const savedWin = await mgr.resolveDirtyClosePrompt("save");
    assert.equal(savedWin, false);
    const promptAfterWinErr = mgr.getDirtyClosePrompt();
    assert.ok(promptAfterWinErr);
    assert.equal(promptAfterWinErr.busy, false, "window_close prompt.busy MUST reset to false");
    assert.ok(promptAfterWinErr.error);

    // Retry succeeds cleanly once transport recovers
    shouldThrow = false;
    assert.equal(await mgr.resolveDirtyClosePrompt("save"), true);
    assert.equal(mgr.getDirtyClosePrompt(), null);
    assert.deepEqual(closedIds, []);
  } finally {
    dom.restore();
  }
});

test("[Wave 3 MEDIUM-4] Split View divider drag listeners and .is-dragging state are cleaned up on teardown, collapse, and Files switch", () => {
  const dom = installFakeDom();
  try {
    let stateChanges = 0;
    const mgr = new TabWorkspaceManager({
      onStateChanged: () => {
        stateChanges += 1;
      },
      onCloseTabConfirmed: () => {},
    });

    const d1 = makeTabDesc("doc-drag-1", "A.docx");
    const d2 = makeTabDesc("doc-drag-2", "B.xlsx");
    mgr.openOrFocusTab(d1, mgr.createDocumentTabPane(d1, document.createElement("div")).paneEl);
    mgr.openOrFocusTab(d2, mgr.createDocumentTabPane(d2, document.createElement("div")).paneEl, {
      openToSide: true,
    });

    const stage = document.createElement("div");
    mgr.syncDocumentStageDom(stage);
    const divider = stage.querySelector('[data-split-divider="true"]');
    assert.ok(divider, "Split View divider must be mounted");

    // Start dragging the divider
    divider.dispatchEvent({ type: "pointerdown", button: 0, pointerId: 1 });
    assert.equal(divider.classList.contains("is-dragging"), true);

    // Global teardown mid-drag MUST clear .is-dragging and detach window pointer listeners
    mgr.purgeAllForGlobalTeardown();
    assert.equal(divider.classList.contains("is-dragging"), false);

    const stateChangesAfterPurge = stateChanges;
    const ratioAfterPurge = mgr.getSplitRatioPercent();
    dom.fakeWindow.dispatchEvent({ type: "pointermove", clientX: 350 });
    assert.equal(
      mgr.getSplitRatioPercent(),
      ratioAfterPurge,
      "stray pointermove after global teardown must not mutate split ratio",
    );
    assert.equal(
      stateChanges,
      stateChangesAfterPurge,
      "stray pointermove after global teardown must not fire onStateChanged",
    );

    // Reopen 2 tabs, start dragging, and switch to Files -> must also clean up drag listeners
    mgr.openOrFocusTab(d1, mgr.createDocumentTabPane(d1, document.createElement("div")).paneEl);
    mgr.openOrFocusTab(d2, mgr.createDocumentTabPane(d2, document.createElement("div")).paneEl, {
      openToSide: true,
    });
    mgr.syncDocumentStageDom(stage);
    divider.dispatchEvent({ type: "pointerdown", button: 0, pointerId: 2 });
    assert.equal(divider.classList.contains("is-dragging"), true);
    mgr.activateTab(FILES_TAB_ID);
    assert.equal(divider.classList.contains("is-dragging"), false);

    const stateChangesAfterFiles = stateChanges;
    dom.fakeWindow.dispatchEvent({ type: "pointermove", clientX: 650 });
    assert.equal(stateChanges, stateChangesAfterFiles);
  } finally {
    dom.restore();
  }
});

// ---------------------------------------------------------------------------
// 10. Iteration 3 Regression Tests (Mid-Open Teardown Race & Duplicate Local Disposal)
// ---------------------------------------------------------------------------

test("[Wave 3 R3 HIGH-1 & MEDIUM-1] main.ts enforces globalTeardownGeneration, post-await eligibility gates, tri-state registerDocumentTab, and duplicate local controller disposal", () => {
  const mainSrc = fs
    .readFileSync(path.join(UI_ROOT, "src", "main.ts"), "utf8")
    .replace(/\r\n/g, "\n")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/.*$/gm, "");

  // 1. Monotonic globalTeardownGeneration incremented at the top of purgeAllTabsAndExitFocusMode
  assert.ok(
    /let\s+globalTeardownGeneration\s*=\s*0;/.test(mainSrc),
    "main.ts must declare monotonic globalTeardownGeneration counter",
  );
  const purgeIdx = mainSrc.indexOf("async function purgeAllTabsAndExitFocusMode(");
  assert.notEqual(purgeIdx, -1, "purgeAllTabsAndExitFocusMode must exist");
  const purgeBody = mainSrc.slice(purgeIdx, purgeIdx + 350);
  const genIncPos = purgeBody.indexOf("globalTeardownGeneration += 1;");
  const clearInFlightPos = purgeBody.indexOf("inFlightDocumentOpens.clear();");
  assert.ok(
    genIncPos !== -1 && clearInFlightPos !== -1 && genIncPos < clearInFlightPos,
    "purgeAllTabsAndExitFocusMode must increment globalTeardownGeneration at the top before clearing tabs",
  );

  // 2. isDocumentEligibleForTabRegistration checks teardown gen, unlock state, display protection, and open_document_sessions
  const eligIdx = mainSrc.indexOf("function isDocumentEligibleForTabRegistration(");
  assert.notEqual(eligIdx, -1, "isDocumentEligibleForTabRegistration helper must exist");
  const eligEnd = mainSrc.indexOf("function disposeLocalTabEntryOnly(", eligIdx);
  assert.notEqual(eligEnd, -1, "disposeLocalTabEntryOnly helper must exist after eligibility helper");
  const eligBody = mainSrc.slice(eligIdx, eligEnd);
  assert.ok(
    eligBody.includes("expectedTeardownGen !== globalTeardownGeneration"),
    "isDocumentEligibleForTabRegistration must reject stale teardown generations",
  );
  assert.ok(
    eligBody.includes("!isWorkspaceUnlocked() || isDisplayProtectionBlocked()"),
    "isDocumentEligibleForTabRegistration must fail closed when locked or display-protection blocked",
  );
  assert.ok(
    eligBody.includes("state.session?.open_document_sessions.some("),
    "isDocumentEligibleForTabRegistration must require active Rust open_document_sessions membership",
  );

  // 3. disposeLocalTabEntryOnly scrubs all 4 controller kinds WITHOUT closing Rust sessions or live watermarks
  const dupRustIdx = mainSrc.indexOf("function disposeDuplicateTabEntryAndRustSession(", eligEnd);
  assert.notEqual(dupRustIdx, -1, "disposeDuplicateTabEntryAndRustSession must exist");
  const disposeLocalBody = mainSrc.slice(eligEnd, dupRustIdx);
  assert.ok(disposeLocalBody.includes("entry.controller.dispose()"));
  assert.ok(disposeLocalBody.includes('entry.controller.wipeForPurge("duplicate_tab_open")'));
  assert.ok(disposeLocalBody.includes("entry.wrapperEl.replaceChildren()"));
  assert.ok(disposeLocalBody.includes('entry.controller.purgeLocalOnly("duplicate_tab_open")'));
  assert.ok(disposeLocalBody.includes('entry.controller.purgeLocalOnly("duplicate_tab_open", false)'));
  assert.equal(
    /destroyPerTabWatermark|lokCloseDocument|editorIoCloseDocument|closeViewOnlyDocument|closeDocumentSession/.test(
      disposeLocalBody,
    ),
    false,
    "disposeLocalTabEntryOnly must NEVER touch live tab watermarks or Rust sessions",
  );

  // 4. Tri-state registerDocumentTab runs eligibility gate FIRST, then duplicate docId local disposal
  const regIdx = mainSrc.indexOf("function registerDocumentTab(");
  assert.notEqual(regIdx, -1, "registerDocumentTab must exist");
  const regEnd = mainSrc.indexOf("function getFocusedOrActiveLokController(", regIdx);
  assert.notEqual(regEnd, -1);
  const regBody = mainSrc.slice(regIdx, regEnd);
  assert.ok(
    /type\s+RegisterDocumentTabResult\s*=\s*"created"\s*\|\s*"duplicate_focused"\s*\|\s*"ineligible"/.test(
      mainSrc,
    ),
    "main.ts must define tri-state RegisterDocumentTabResult",
  );
  assert.ok(
    regBody.includes("expectedTeardownGen?: number"),
    "registerDocumentTab must accept expectedTeardownGen",
  );
  const eligGatePos = regBody.indexOf("isDocumentEligibleForTabRegistration(");
  const dupCheckPos = regBody.indexOf("if (openTabEntries.has(docId))");
  assert.ok(
    eligGatePos !== -1 && dupCheckPos !== -1 && eligGatePos < dupCheckPos,
    "registerDocumentTab MUST check isDocumentEligibleForTabRegistration BEFORE duplicate docId handling",
  );
  assert.ok(
    regBody.includes('return "ineligible";') &&
      regBody.includes('return "duplicate_focused";') &&
      regBody.includes('return "created";'),
    "registerDocumentTab must return all 3 tri-state outcomes",
  );
  const dupBranchSlice = regBody.slice(dupCheckPos, regBody.indexOf('return "duplicate_focused";', dupCheckPos));
  assert.ok(
    dupBranchSlice.includes("disposeLocalTabEntryOnly(entry)"),
    "registerDocumentTab duplicate docId branch must dispose redundant local controller via disposeLocalTabEntryOnly",
  );

  // 5. No legacy boolean `!registerDocumentTab(` call sites remain (which would falsely treat "ineligible" as success)
  assert.equal(
    /!\s*registerDocumentTab\s*\(/.test(mainSrc),
    false,
    "all registerDocumentTab call sites must inspect tri-state result rather than boolean negation",
  );

  // 6. All document-open entry points capture openTeardownGen and guard post-await writes
  const openFns = [
    "async function openDocumentInEditor(",
    "async function openExistingEditableMarkdownInWiki(",
    "async function handleOpenDocument(",
    "async function handleOpenInMarkdownWiki(",
    "async function handleOpenInSecureViewer(",
    "async function openOfficeDocumentInLok(",
    "async function handleOpenExistingInLok(",
  ];
  for (const sig of openFns) {
    const start = mainSrc.indexOf(sig);
    assert.notEqual(start, -1, `${sig} must exist`);
    const nextFn = mainSrc.indexOf("\nasync function ", start + sig.length);
    const fnBody = mainSrc.slice(start, nextFn === -1 ? mainSrc.length : nextFn);
    assert.ok(
      fnBody.includes("openTeardownGen"),
      `${sig} must capture openTeardownGen`,
    );
    assert.ok(
      fnBody.includes("expectedTeardownGen: openTeardownGen"),
      `${sig} must pass expectedTeardownGen: openTeardownGen into registerDocumentTab`,
    );
    assert.ok(
      fnBody.includes("isDocumentEligibleForTabRegistration("),
      `${sig} must enforce post-await isDocumentEligibleForTabRegistration`,
    );
  }

  // 7. openOfficeDocumentInLok checks eligibility AFTER refreshSnapshot and BEFORE watermarkCoordinator.setVerifiedSpec
  const lokOpenIdx = mainSrc.indexOf("async function openOfficeDocumentInLok(");
  const lokOpenEnd = mainSrc.indexOf("async function handleOpenExistingInLok(", lokOpenIdx);
  const lokOpenBody = mainSrc.slice(lokOpenIdx, lokOpenEnd);
  const lokRefreshPos = lokOpenBody.indexOf("await refreshSnapshot(new Set([docId]))");
  const lokEligPos = lokOpenBody.indexOf("isDocumentEligibleForTabRegistration(docId, openTeardownGen)");
  const lokSpecPos = lokOpenBody.indexOf("watermarkCoordinator.setVerifiedSpec(docId, opened.watermark_spec)");
  assert.ok(
    lokRefreshPos !== -1 &&
      lokEligPos !== -1 &&
      lokSpecPos !== -1 &&
      lokRefreshPos < lokEligPos &&
      lokEligPos < lokSpecPos,
    "openOfficeDocumentInLok must check isDocumentEligibleForTabRegistration after refreshSnapshot and BEFORE watermarkCoordinator.setVerifiedSpec",
  );

  // 8. Structured editor branch in handleOpenDocument checks eligibility before registerDocumentTab & NEVER sets openedSuccessfully on "ineligible"
  const handleOpenIdx = mainSrc.indexOf("async function handleOpenDocument(");
  const handleOpenEnd = mainSrc.indexOf("async function handleOpenInMarkdownWiki(", handleOpenIdx);
  const handleOpenBody = mainSrc.slice(handleOpenIdx, handleOpenEnd);
  const editorPipePos = handleOpenBody.indexOf("tabEditor.openEditableDocumentViaMemoryPipe(");
  const editorRegPos = handleOpenBody.indexOf("registerDocumentTab(doc, placeholderEntry,", editorPipePos);
  assert.notEqual(editorPipePos, -1);
  assert.notEqual(editorRegPos, -1);
  const postEditorSlice = handleOpenBody.slice(editorPipePos, editorRegPos);
  assert.ok(
    postEditorSlice.includes("isDocumentEligibleForTabRegistration(docId, openTeardownGen)"),
    "structured editor open path must check eligibility post-await before registerDocumentTab",
  );
  const editorAfterReg = handleOpenBody.slice(editorRegPos, editorRegPos + 320);
  assert.ok(
    editorAfterReg.includes('if (regResult === "ineligible") {\n          return;\n        }'),
    'structured editor open path must return without marking openedSuccessfully=true when registerDocumentTab returns "ineligible"',
  );

  // 9. Per-tab onViewportPurged guards live tab watermark from redundant duplicate controller disposal
  const guardedPurgeMatches = mainSrc.match(
    /onViewportPurged:\s*\(\)\s*=>\s*\{\s*const current = openTabEntries\.get\(docId\);\s*if \(!current \|\| current\.controller === ctrl\)/g,
  );
  assert.equal(
    guardedPurgeMatches?.length ?? 0,
    3,
    "viewer, wiki, and lok per-tab factories must guard onViewportPurged against clobbering a live tab watermark",
  );
});

// ---------------------------------------------------------------------------
// 11. PR #157 Review Hardening Regression Tests (H1, H2, H3, M2, M3, L2)
// ---------------------------------------------------------------------------

test("[#150 H1] Integrated LokEditorController + capture-phase workspace shortcuts never leak Ctrl+1, Ctrl+W, Ctrl+Tab, Ctrl+Shift+F, or F11 into lok_post_key", async () => {
  const dom = installFakeDom();
  try {
    const postedKeys = [];
    const lokCtrl = new LokEditorController({
      ipc: {
        lokPostKey: async (req) => {
          postedKeys.push(req);
          return { ok: true, dirty: false };
        },
      },
    });

    // Seed active watermarked LOK document state so keydown/keyup would normally post to LOK.
    lokCtrl["activeDocument"] = {
      document_session_id: "doc-lok-h1",
      original_filename: "Memo.docx",
      virtual_path: "/Memo.docx",
      format: "docx",
      watermark_required: true,
    };
    lokCtrl["activeWatermarkSpec"] = {
      document_session_id: "doc-lok-h1",
      workspace_id: "ws-1",
      resource_id: "res-1",
      claim_id: "claim-1",
      access_mode: "editable",
      watermark_required: true,
      watermark_label: "CONFIDENTIAL",
      user_id: "usr-1",
      username: "alice@veil.test",
      session_id: "sess-1",
      client_ip: "127.0.0.1",
      server_time_utc: "2026-12-09T00:00:00Z",
      server_time_utc_ms: 1_796_774_400_000,
      opened_at: "2026-12-09T00:00:00Z",
      claim_expires_at: "2099-01-01T00:00:00Z",
      server_verified: true,
    };
    lokCtrl["watermarkTamperLocked"] = false;
    lokCtrl["watermarkError"] = null;
    assert.equal(lokCtrl.isWatermarkGatePassing(), true);

    const canvasViewport = lokCtrl["canvasViewportEl"];
    assert.ok(canvasViewport, "LokEditorController must expose canvasViewportEl");

    // Verify helper directly + dispatch both keydown and keyup on canvasViewportEl.
    const workspaceCombos = [
      { key: "1", code: "Digit1", ctrlKey: true, metaKey: false, shiftKey: false, altKey: false },
      { key: "w", code: "KeyW", ctrlKey: true, metaKey: false, shiftKey: false, altKey: false },
      { key: "Tab", code: "Tab", ctrlKey: true, metaKey: false, shiftKey: false, altKey: false },
      { key: "Tab", code: "Tab", ctrlKey: true, metaKey: false, shiftKey: true, altKey: false },
      { key: "F", code: "KeyF", ctrlKey: true, metaKey: false, shiftKey: true, altKey: false },
      { key: "F11", code: "F11", ctrlKey: false, metaKey: false, shiftKey: false, altKey: false },
    ];

    for (const combo of workspaceCombos) {
      assert.equal(isReservedTabWorkspaceShortcutKey(combo), true);
      let kdPrevented = false;
      canvasViewport.dispatchEvent({
        type: "keydown",
        ...combo,
        preventDefault() {
          kdPrevented = true;
        },
        stopImmediatePropagation() {},
      });
      canvasViewport.dispatchEvent({
        type: "keyup",
        ...combo,
        preventDefault() {},
        stopImmediatePropagation() {},
      });
      assert.equal(kdPrevented, true);
    }

    assert.equal(
      postedKeys.length,
      0,
      "reserved tab-workspace shortcuts MUST NEVER post key_input or key_up into LibreOfficeKit",
    );

    // Normal typing inside LOK canvas still posts key_input & key_up.
    canvasViewport.dispatchEvent({
      type: "keydown",
      key: "a",
      code: "KeyA",
      ctrlKey: false,
      metaKey: false,
      shiftKey: false,
      altKey: false,
      preventDefault() {},
      stopImmediatePropagation() {},
    });
    assert.equal(postedKeys.length, 1);

    // Static check: main.ts attaches global keydown in capture phase (`true`) and calls stopImmediatePropagation()
    const mainSrc = fs
      .readFileSync(path.join(UI_ROOT, "src", "main.ts"), "utf8")
      .replace(/\r\n/g, "\n");
    assert.ok(
      /document\.addEventListener\(\s*"keydown",\s*\(event\)\s*=>\s*\{[\s\S]*?event\.stopImmediatePropagation\?\.\(\);[\s\S]*?\},\s*true,\s*\);/.test(
        mainSrc,
      ),
      "main.ts must intercept tab-workspace shortcuts in capture phase with stopImmediatePropagation()",
    );
  } finally {
    dom.restore();
  }
});

test("[#150 H2] Wired window-close dirty confirmation preserves open tabs on Cancel, triggers onWindowCloseApproved on Discard/Save, and removes destructive beforeunload wipes", async () => {
  const dom = installFakeDom();
  try {
    let windowCloseApprovedCount = 0;
    const savedIds = [];
    const mgr = new TabWorkspaceManager({
      onStateChanged: () => {},
      onSaveTab: async (tabId) => {
        savedIds.push(tabId);
        return true;
      },
      onCloseTabConfirmed: () => {},
      onWindowCloseApproved: () => {
        windowCloseApprovedCount += 1;
      },
    });

    const d1 = makeTabDesc("doc-winclose-1", "Board.docx", { dirty: true });
    mgr.openOrFocusTab(d1, mgr.createDocumentTabPane(d1, document.createElement("div")).paneEl);

    // 1. Native CloseRequested -> requestWindowClose() prompts instead of closing immediately.
    assert.equal(mgr.requestWindowClose(), false);
    assert.equal(mgr.getDirtyClosePrompt()?.kind, "window_close");
    assert.equal(windowCloseApprovedCount, 0);

    // 2. Clicking Cancel keeps the tab open and does NOT approve close.
    assert.equal(await mgr.resolveDirtyClosePrompt("cancel"), false);
    assert.equal(mgr.getDirtyClosePrompt(), null);
    assert.equal(mgr.getTabs().length, 1);
    assert.equal(windowCloseApprovedCount, 0);

    // 3. Re-requesting close and choosing Save All saves dirty tabs and invokes onWindowCloseApproved.
    assert.equal(mgr.requestWindowClose(), false);
    assert.equal(await mgr.resolveDirtyClosePrompt("save"), true);
    assert.deepEqual(savedIds, ["doc-winclose-1"]);
    assert.equal(windowCloseApprovedCount, 1);

    // 4. Static verification: lokCanvas.ts and viewerPanel.ts moved off cancellable beforeunload onto pagehide/unload,
    //    and main.ts wires onWindowCloseRequested -> requestWindowClose -> approveWindowClose.
    const lokSrc = fs.readFileSync(path.join(UI_ROOT, "src", "lokCanvas.ts"), "utf8");
    const viewerSrc = fs.readFileSync(path.join(UI_ROOT, "src", "viewerPanel.ts"), "utf8");
    const mainSrc = fs.readFileSync(path.join(UI_ROOT, "src", "main.ts"), "utf8");
    assert.equal(lokSrc.includes('"beforeunload"'), false, "lokCanvas.ts must not wipe on cancellable beforeunload");
    assert.equal(viewerSrc.includes('"beforeunload"'), false, "viewerPanel.ts must not wipe on cancellable beforeunload");
    assert.ok(lokSrc.includes('"pagehide"') && lokSrc.includes('"unload"'));
    assert.ok(viewerSrc.includes('"pagehide"') && viewerSrc.includes('"unload"'));
    assert.ok(mainSrc.includes("onWindowCloseRequested("));
    assert.ok(mainSrc.includes("approveWindowClose("));
  } finally {
    dom.restore();
  }
});

test("[#150 H3] Inner Close buttons in LOK, Markdown Wiki, and EditorSaveControls route through onRequestCloseTab without silently discarding dirty edits", () => {
  const dom = installFakeDom();
  try {
    const requestedCloseIds = [];

    // 1. LokEditorController inner close button
    const lokCtrl = new LokEditorController({
      onRequestCloseTab: (id) => {
        requestedCloseIds.push(`lok:${id}`);
      },
    });
    lokCtrl["activeDocument"] = {
      document_session_id: "doc-lok-close",
      original_filename: "Deck.pptx",
      virtual_path: "/Deck.pptx",
      format: "pptx",
    };
    const lokCloseBtn = lokCtrl.getElement().querySelector('[data-lok-close-btn="true"]');
    assert.ok(lokCloseBtn);
    lokCloseBtn.dispatchEvent({ type: "click" });
    assert.deepEqual(requestedCloseIds, ["lok:doc-lok-close"]);

    // 2. MarkdownWikiController inner close button
    const wikiCtrl = new MarkdownWikiController({
      onRequestCloseTab: (id) => {
        requestedCloseIds.push(`wiki:${id}`);
      },
    });
    wikiCtrl["activeBuffer"] = {
      document_session_id: "doc-wiki-close",
      original_filename: "Notes.md",
      virtual_path: "/Notes.md",
      dirty: true,
    };
    const wikiCloseBtn = wikiCtrl["closeBtn"];
    assert.ok(wikiCloseBtn);
    wikiCloseBtn.dispatchEvent({ type: "click" });
    assert.deepEqual(requestedCloseIds, ["lok:doc-lok-close", "wiki:doc-wiki-close"]);

    // 3. EditorSaveControlsController inner close button
    const saveCtrl = new EditorSaveControlsController();
    const bar = saveCtrl.renderBar(
      {
        document_session_id: "doc-ed-close",
        original_filename: "Plain.txt",
        virtual_path: "/Plain.txt",
        dirty: true,
        revision: 2,
        plaintext_bytes: 12,
        plaintext_sha256: "abc",
        modified_at: "2026-01-01T00:00:00Z",
        content: { format: "txt", text: "unsaved text" },
      },
      false,
      {
        onRender: () => {},
        onRequestCloseTab: (id) => {
          requestedCloseIds.push(`editor:${id}`);
        },
      },
    );
    const edCloseBtn = bar.querySelector('[data-editor-action="close"]');
    assert.ok(edCloseBtn);
    edCloseBtn.dispatchEvent({ type: "click" });
    assert.deepEqual(requestedCloseIds, [
      "lok:doc-lok-close",
      "wiki:doc-wiki-close",
      "editor:doc-ed-close",
    ]);
  } finally {
    dom.restore();
  }
});

test("[#150 M2] EditorViewportController acquires a PrintAndDlpCoordinator print lease on open and wipes state on print attempt", async () => {
  const dom = installFakeDom();
  try {
    const coord = new PrintAndDlpCoordinator(dom.fakeDocument, dom.fakeWindow);
    const blockedDocs = [];
    const ctrl = new EditorViewportController({
      printDlpCoordinator: coord,
      onPrintBlocked: (docId) => blockedDocs.push(docId),
    });

    assert.equal(ctrl.hasActivePrintLease(), false);
    assert.equal(coord.getPrintLeaseCount(), 0);

    await ctrl.openInEmbeddedEditor("doc-basic-print", "sess-1", () => {}, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () => ({
          document_session_id: "doc-basic-print",
          workspace_id: "ws-1",
          resource_id: "res-1",
          claim_id: "claim-1",
          access_mode: "editable",
          watermark_required: true,
          watermark_label: "CONFIDENTIAL",
          user_id: "usr-1",
          username: "alice@veil.test",
          session_id: "sess-1",
          client_ip: "127.0.0.1",
          server_time_utc: "2026-12-09T00:00:00Z",
          server_time_utc_ms: 1_796_774_400_000,
          opened_at: "2026-12-09T00:00:00Z",
          claim_expires_at: "2099-01-01T00:00:00Z",
          server_verified: true,
        }),
        editorOpenSession: async () => ({
          document_session_id: "doc-basic-print",
          original_filename: "Draft.txt",
          virtual_path: "/Draft.txt",
          dirty: true,
          revision: 1,
          plaintext_bytes: 16,
          plaintext_sha256: "deadbeef",
          modified_at: "2026-01-01T00:00:00Z",
          content: { format: "txt", text: "sensitive draft" },
          runtime: {
            health: "ready",
            active_editor_sessions: 1,
          },
        }),
      },
    });

    assert.equal(ctrl.hasActivePrintLease(), true);
    assert.equal(coord.getPrintLeaseCount(), 1);
    assert.equal(ctrl.getActiveDocumentId(), "doc-basic-print");

    // Triggering window.print() must wipe local buffer, fire onPrintBlocked, and release lease.
    dom.fakeWindow.print();
    assert.equal(ctrl.getActiveDocumentId(), null);
    assert.equal(ctrl.hasActivePrintLease(), false);
    assert.equal(coord.getPrintLeaseCount(), 0);
    assert.deepEqual(blockedDocs, ["doc-basic-print"]);
  } finally {
    dom.restore();
  }
});

test("[#150 M3] PrintAndDlpCoordinator normalizes WebKit Text-node targets so Split View sibling editable copy/cut/contextmenu is never falsely blocked", () => {
  const dom = installFakeDom();
  try {
    const coord = new PrintAndDlpCoordinator(dom.fakeDocument, dom.fakeWindow);
    const viewOnlyRoot = document.createElement("div");
    const blockedActions = [];
    const lease = coord.acquireViewOnlyDlpGuard({
      viewerRoot: viewOnlyRoot,
      devtoolsDisabled: true,
      isActivePane: () => true,
      onBlockedAction: (action) => blockedActions.push(action),
    });

    // Build an editable Split View sibling pane containing a paragraph and a synthetic WebKit Text node.
    const editablePane = document.createElement("div");
    editablePane.setAttribute("data-tab-access-mode", "editable");
    const paragraph = document.createElement("p");
    editablePane.appendChild(paragraph);
    const syntheticTextNode = { nodeType: 3, parentElement: paragraph };

    for (const evtType of ["copy", "cut", "contextmenu"]) {
      const evt = {
        type: evtType,
        target: syntheticTextNode,
        prevented: false,
        preventDefault() {
          this.prevented = true;
        },
        stopImmediatePropagation() {},
      };
      dom.fakeDocument.dispatchEvent(evt);
      assert.equal(
        evt.prevented,
        false,
        `${evtType} on WebKit Text node inside editable Split View sibling must NOT be blocked`,
      );
    }
    assert.deepEqual(blockedActions, []);

    // Events inside the View-Only pane itself MUST still be blocked.
    const voChild = document.createElement("span");
    viewOnlyRoot.appendChild(voChild);
    const voTextNode = { nodeType: 3, parentElement: voChild };
    const voCopy = {
      type: "copy",
      target: voTextNode,
      prevented: false,
      preventDefault() {
        this.prevented = true;
      },
      stopImmediatePropagation() {},
    };
    dom.fakeDocument.dispatchEvent(voCopy);
    assert.equal(voCopy.prevented, true);
    assert.deepEqual(blockedActions, ["clipboard_copy"]);

    lease.release();
  } finally {
    dom.restore();
  }
});

test("[#150 L2] MarkdownWikiController scopes TOC heading anchor lookup to its own previewArticleEl in Split View", () => {
  const dom = installFakeDom();
  try {
    const wikiA = new MarkdownWikiController({});
    const wikiB = new MarkdownWikiController({});

    const scrolled = [];
    const headingA = document.createElement("h1");
    headingA.id = "wiki-heading-overview";
    headingA.scrollIntoView = () => scrolled.push("paneA");
    wikiA["previewArticleEl"].appendChild(headingA);

    const headingB = document.createElement("h1");
    headingB.id = "wiki-heading-overview";
    headingB.scrollIntoView = () => scrolled.push("paneB");
    wikiB["previewArticleEl"].appendChild(headingB);

    // Even if global document.getElementById would return headingA, Pane B must scroll headingB.
    dom.fakeDocument.getElementById = () => headingA;
    wikiB["scrollToHeading"]("overview");
    wikiA["scrollToHeading"]("overview");

    assert.deepEqual(scrolled, ["paneB", "paneA"]);
  } finally {
    dom.restore();
  }
});

test("[#150 H3] EditorViewportController.renderCard Close Document routes through onRequestCloseTab / dirty-close confirmation instead of silently wiping unsaved edits", async () => {
  const dom = installFakeDom();
  try {
    const docId = "doc-basic-dirty-close";
    const ctrl = new EditorViewportController();
    const closedSessions = [];

    await ctrl.openInEmbeddedEditor(docId, "sess-1", () => {}, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () => ({
          document_session_id: docId,
          workspace_id: "ws-1",
          resource_id: "res-1",
          claim_id: "claim-1",
          access_mode: "editable",
          watermark_required: true,
          watermark_label: "CONFIDENTIAL",
          user_id: "usr-1",
          username: "alice@veil.test",
          session_id: "sess-1",
          client_ip: "127.0.0.1",
          server_time_utc: "2026-12-09T00:00:00Z",
          server_time_utc_ms: 1_796_774_400_000,
          opened_at: "2026-12-09T00:00:00Z",
          claim_expires_at: "2099-01-01T00:00:00Z",
          server_verified: true,
        }),
        editorOpenSession: async () => ({
          document_session_id: docId,
          original_filename: "Notes.txt",
          virtual_path: "/Notes.txt",
          format: "txt",
          dirty: true,
          revision: 1,
          plaintext_bytes: 19,
          plaintext_sha256: "cafebabe",
          modified_at: "2026-01-01T00:00:00Z",
          content: { format: "txt", text: "unsaved basic edits" },
          runtime: {
            health: "ready",
            active_editor_sessions: 1,
          },
        }),
      },
    });

    assert.equal(ctrl.getActiveDocumentId(), docId);

    const workspace = new TabWorkspaceManager({
      onStateChanged: () => {},
      onSaveTab: async () => true,
      onCloseTabConfirmed: async (id) => {
        closedSessions.push(id);
      },
    });
    const desc = makeTabDesc(docId, "Notes.txt", { dirty: true });
    workspace.openOrFocusTab(
      desc,
      workspace.createDocumentTabPane(desc, document.createElement("div")).paneEl,
    );

    const requestedCloseIds = [];
    const card = ctrl.renderCard(false, () => {}, {
      onRequestCloseTab: (id) => {
        requestedCloseIds.push(id);
        workspace.requestCloseTab(id);
      },
      onDocumentClosed: (id) => {
        closedSessions.push(`direct:${id}`);
      },
    });

    const toolbar = card.querySelector(".editor-toolbar-actions");
    assert.ok(toolbar, "renderCard must render .editor-toolbar-actions");
    const closeBtn = toolbar
      .querySelectorAll("button")
      .find((b) => b.textContent.trim() === "Close Document");
    assert.ok(closeBtn, "renderCard toolbar must include Close Document button");

    closeBtn.click();
    await new Promise((r) => setImmediate(r));

    assert.deepEqual(
      requestedCloseIds,
      [docId],
      "clicking Close Document inside renderCard must route through saveOptions.onRequestCloseTab",
    );
    assert.equal(
      closedSessions.length,
      0,
      "clicking Close Document on a dirty Basic Editor tab MUST NOT immediately close/wipe the session",
    );
    assert.equal(
      ctrl.getActiveDocumentId(),
      docId,
      "dirty Basic Editor buffer must remain intact while dirty-close modal is pending",
    );
    assert.ok(
      workspace.renderDirtyCloseModal(),
      "dirty-close confirmation modal must open when clicking Close Document on a dirty Basic Editor tab",
    );
  } finally {
    dom.restore();
  }
});

test("[BUG 1] Editable .txt and fallback .docx basic-editor tabs open immediately enabled during outer runAction state.busy and isolate per-tab busy from sibling tabs", async () => {
  const dom = installFakeDom();
  try {
    // Simulate main.ts `runAction` holding outer global `state.busy === true` while
    // opening documents into persistent TabWorkspaceManager panes (which are NOT rebuilt
    // when outer `state.busy` resets to `false` in `runAction`'s `finally` block).
    let outerStateBusy = true;

    const workspace = new TabWorkspaceManager({
      onStateChanged: () => {},
      onSaveTab: async () => true,
      onCloseTabConfirmed: async () => {},
    });

    const makeWatermarkSpec = (docId) => ({
      document_session_id: docId,
      workspace_id: "ws-1",
      resource_id: `res-${docId}`,
      claim_id: `claim-${docId}`,
      access_mode: "editable",
      watermark_required: true,
      watermark_label: "CONFIDENTIAL",
      user_id: "usr-1",
      username: "alice@veil.test",
      session_id: "sess-bug1",
      client_ip: "127.0.0.1",
      server_time_utc: "2026-12-09T00:00:00Z",
      server_time_utc_ms: 1_796_774_400_000,
      opened_at: "2026-12-09T00:00:00Z",
      claim_expires_at: "2099-01-01T00:00:00Z",
      server_verified: true,
    });

    let resolveTxtSave = null;
    let resolveTxtEdit = null;
    let txtHealthCalls = 0;
    let txtEditCalls = 0;

    const txtDocId = "doc-bug1-txt";
    const txtCtrl = new EditorViewportController();
    const txtWrapper = document.createElement("div");
    const txtDesc = makeTabDesc(txtDocId, "Notes.txt");
    workspace.openOrFocusTab(
      txtDesc,
      workspace.createDocumentTabPane(txtDesc, txtWrapper).paneEl,
    );

    const txtSaveIpc = {
      editorIoSaveDocument: async (req) => {
        await new Promise((r) => {
          resolveTxtSave = r;
        });
        return {
          document_session_id: req.document_session_id,
          workspace_id: "ws-1",
          resource_id: `res-${txtDocId}`,
          previous_opaque_blob_id: "blob-1",
          opaque_blob_id: "blob-2",
          blob_version: "v2",
          previous_key_version: 1,
          key_version: req.rotate_key ? 2 : 1,
          rotated: Boolean(req.rotate_key),
          nonce_refreshed: true,
          cipher_suite: "aes-256-gcm",
          document_version: 2,
          plaintext_bytes: 18,
          ciphertext_bytes: 128,
          plaintext_sha256: "a".repeat(64),
          modified_at: "2026-12-09T00:01:00Z",
          revoked_previous_envelopes: 0,
          stored_new_envelopes: 0,
          closed_after_save: false,
          purged_targets: 0,
        };
      },
    };

    const renderTxtWrapper = () => {
      // Matches fixed `renderEditorTabWrapper` in main.ts: passes `false` (never outer `state.busy`).
      const card = txtCtrl.renderCard(false, renderTxtWrapper, {
        expectedSessionId: "sess-bug1",
        saveIpc: txtSaveIpc,
        onRequestCloseTab: (id) => {
          void workspace.requestCloseTab(id);
        },
      });
      txtWrapper.replaceChildren(card);
    };

    await txtCtrl.openEditableDocumentViaMemoryPipe(
      {
        workspace_id: "ws-1",
        resource_id: `res-${txtDocId}`,
        expected_session_id: "sess-bug1",
        close_previous_editor_sessions: false,
      },
      renderTxtWrapper,
      {
        watermarkRequired: true,
        ipc: {
          editorIoOpenDocument: async () => ({
            document: {
              document_session_id: txtDocId,
              workspace_id: "ws-1",
              resource_id: `res-${txtDocId}`,
              opaque_blob_id: "blob-1",
              key_version: 1,
              cipher_suite: "aes-256-gcm",
              claim_id: `claim-${txtDocId}`,
              access_mode: "editable",
              watermark_required: true,
              original_filename: "Notes.txt",
              virtual_path: "/Notes.txt",
              mime_hint: "text/plain",
              document_version: 1,
              plaintext_bytes: 11,
              plaintext_sha256: "b".repeat(64),
              opened_at: "2026-12-09T00:00:00Z",
              modified_at: "2026-12-09T00:00:00Z",
              claim_expires_at: "2099-01-01T00:00:00Z",
              server_key_id: "ed25519-k1",
            },
            purged_previous_sessions: 0,
            buffer: {
              document_session_id: txtDocId,
              original_filename: "Notes.txt",
              virtual_path: "/Notes.txt",
              format: "txt",
              dirty: false,
              revision: 1,
              plaintext_bytes: 11,
              plaintext_sha256: "b".repeat(64),
              modified_at: "2026-12-09T00:00:00Z",
              content: { format: "txt", text: "Hello Veil!" },
              runtime: { health: "ready", active_editor_sessions: 1 },
            },
          }),
          getDocumentWatermarkSpec: async () => makeWatermarkSpec(txtDocId),
          editorHealth: async () => {
            txtHealthCalls += 1;
            return { health: "ready", active_editor_sessions: 1 };
          },
          editorApplyEdit: async (req) => {
            txtEditCalls += 1;
            await new Promise((r) => {
              resolveTxtEdit = r;
            });
            return {
              document_session_id: req.document_session_id,
              original_filename: "Notes.txt",
              virtual_path: "/Notes.txt",
              format: "txt",
              dirty: true,
              revision: 2,
              plaintext_bytes: 18,
              plaintext_sha256: "c".repeat(64),
              modified_at: "2026-12-09T00:00:30Z",
              content: { format: "txt", text: "Updated Veil note!" },
              runtime: { health: "ready", active_editor_sessions: 1 },
            };
          },
        },
      },
    );
    // Final mount inside `runAction` while `outerStateBusy` is STILL `true` (exact main.ts:3596 sequence).
    renderTxtWrapper();

    // Open a sibling fallback basic-editor `.docx` tab via `openInEmbeddedEditor` while `outerStateBusy === true`.
    const docxDocId = "doc-bug1-docx";
    const docxCtrl = new EditorViewportController();
    const docxWrapper = document.createElement("div");
    const docxDesc = makeTabDesc(docxDocId, "Memo.docx");
    workspace.openOrFocusTab(
      docxDesc,
      workspace.createDocumentTabPane(docxDesc, docxWrapper).paneEl,
    );
    const renderDocxWrapper = () => {
      const card = docxCtrl.renderCard(false, renderDocxWrapper, {
        expectedSessionId: "sess-bug1",
        onRequestCloseTab: (id) => {
          void workspace.requestCloseTab(id);
        },
      });
      docxWrapper.replaceChildren(card);
    };

    await docxCtrl.openInEmbeddedEditor(docxDocId, "sess-bug1", renderDocxWrapper, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () => makeWatermarkSpec(docxDocId),
        editorOpenSession: async () => ({
          document_session_id: docxDocId,
          original_filename: "Memo.docx",
          virtual_path: "/Memo.docx",
          format: "docx",
          dirty: false,
          revision: 1,
          plaintext_bytes: 16,
          plaintext_sha256: "d".repeat(64),
          modified_at: "2026-12-09T00:00:00Z",
          content: { format: "docx", paragraphs: ["Paragraph 1"] },
          runtime: { health: "ready", active_editor_sessions: 2 },
        }),
      },
    });
    renderDocxWrapper();

    const getTxtControls = () => {
      const buttons = txtWrapper.querySelectorAll("button");
      return {
        textarea: txtWrapper.querySelector("textarea"),
        applyBtn: buttons.find((b) => b.textContent.trim() === "Apply Changes"),
        refreshBtn: buttons.find((b) => b.textContent.trim() === "Refresh Status"),
        saveBtn: txtWrapper.querySelector('[data-editor-action="save"]'),
        rotateBtn: txtWrapper.querySelector('[data-editor-action="save-rotate"]'),
        closeBtn: txtWrapper.querySelector('[data-editor-action="close"]'),
      };
    };

    const getDocxControls = () => {
      const buttons = docxWrapper.querySelectorAll("button");
      return {
        textarea: docxWrapper.querySelector("textarea"),
        applyBtn: buttons.find((b) => b.textContent.trim() === "Apply"),
        deleteBtn: buttons.find((b) => b.textContent.trim() === "Delete"),
        addParaBtn: buttons.find((b) => b.textContent.trim() === "+ Add Paragraph"),
        refreshBtn: buttons.find((b) => b.textContent.trim() === "Refresh Status"),
        saveBtn: docxWrapper.querySelector('[data-editor-action="save"]'),
        rotateBtn: docxWrapper.querySelector('[data-editor-action="save-rotate"]'),
        closeBtn: docxWrapper.querySelector('[data-editor-action="close"]'),
      };
    };

    // 1. Even while outer `state.busy === true`, every control on both `.txt` and fallback `.docx` tabs MUST be enabled.
    assert.equal(outerStateBusy, true);
    for (const [name, el] of Object.entries(getTxtControls())) {
      assert.ok(el, `.txt control '${name}' must be rendered`);
      assert.equal(el.disabled, false, `.txt control '${name}' must be enabled immediately after open`);
    }
    for (const [name, el] of Object.entries(getDocxControls())) {
      assert.ok(el, `fallback .docx control '${name}' must be rendered`);
      assert.equal(el.disabled, false, `fallback .docx control '${name}' must be enabled immediately after open`);
    }

    // 2. Simulate `runAction`'s `finally` resetting `outerStateBusy = false` WITHOUT rebuilding persistent panes.
    outerStateBusy = false;
    assert.equal(outerStateBusy, false);
    for (const [name, el] of Object.entries(getTxtControls())) {
      assert.equal(el.disabled, false, `.txt control '${name}' must remain enabled after outer state.busy resets`);
    }

    // 3. Per-tab busy during in-flight Save on Tab A disables Tab A's controls & blocks concurrent refreshHealth/edit,
    //    WITHOUT freezing sibling Tab B (.docx).
    const saveTask = txtCtrl.saveDocumentAsync(
      renderTxtWrapper,
      { expectedSessionId: "sess-bug1", saveIpc: txtSaveIpc },
      false,
    );
    assert.equal(typeof resolveTxtSave, "function", "Tab A save IPC must be in flight");
    for (const [name, el] of Object.entries(getTxtControls())) {
      assert.equal(el.disabled, true, `Tab A '${name}' must be disabled while Tab A save is in flight`);
    }
    // Defense-in-depth: programmatic refreshHealth while Tab A is saving must be ignored.
    await txtCtrl.refreshHealth(renderTxtWrapper);
    assert.equal(txtHealthCalls, 0, "refreshHealth must be guarded while per-tab save is busy");
    // Sibling Tab B remains completely interactive!
    for (const [name, el] of Object.entries(getDocxControls())) {
      assert.equal(el.disabled, false, `Sibling Tab B '${name}' must NOT be frozen by Tab A's in-flight save`);
    }

    resolveTxtSave();
    const saveOk = await saveTask;
    assert.equal(saveOk, true);
    for (const [name, el] of Object.entries(getTxtControls())) {
      assert.equal(el.disabled, false, `Tab A '${name}' must re-enable after save resolves`);
    }

    // 4. Per-tab busy during in-flight Apply Changes (dispatchEdit) disables Tab A without freezing sibling Tab B.
    const txtBeforeEdit = getTxtControls();
    txtBeforeEdit.textarea.value = "Updated Veil note!";
    txtBeforeEdit.applyBtn.click();
    assert.equal(txtEditCalls, 1);
    assert.equal(typeof resolveTxtEdit, "function", "Tab A edit IPC must be in flight");
    for (const [name, el] of Object.entries(getTxtControls())) {
      assert.equal(el.disabled, true, `Tab A '${name}' must be disabled while Apply Changes is in flight`);
    }
    for (const [name, el] of Object.entries(getDocxControls())) {
      assert.equal(el.disabled, false, `Sibling Tab B '${name}' must NOT be frozen by Tab A's in-flight edit`);
    }

    resolveTxtEdit();
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));
    for (const [name, el] of Object.entries(getTxtControls())) {
      assert.equal(el.disabled, false, `Tab A '${name}' must re-enable after Apply Changes resolves`);
    }
    assert.equal(getTxtControls().textarea.value, "Updated Veil note!");
  } finally {
    dom.restore();
  }
});

test("[BUG 1 & BUG 2] Static main.ts contract: renderEditorTabWrapper passes false (not state.busy) and createPerTabViewerController wires onRequestCloseTab", () => {
  const mainSrc = fs
    .readFileSync(path.join(UI_ROOT, "src", "main.ts"), "utf8")
    .replace(/\r\n/g, "\n")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/.*$/gm, "");

  // BUG 1: renderEditorTabWrapper must pass `false` and NEVER `state.busy` to entry.controller.renderCard(...)
  const renderWrapperStart = mainSrc.indexOf("function renderEditorTabWrapper(");
  assert.notEqual(renderWrapperStart, -1, "renderEditorTabWrapper must exist in main.ts");
  const saveTabStart = mainSrc.indexOf("async function saveTabById(", renderWrapperStart);
  assert.notEqual(saveTabStart, -1, "saveTabById must follow renderEditorTabWrapper in main.ts");
  const renderWrapperBody = mainSrc.slice(renderWrapperStart, saveTabStart);

  assert.equal(
    /entry\.controller\.renderCard\s*\(\s*false\s*,/.test(renderWrapperBody),
    true,
    "renderEditorTabWrapper must pass `false` for global outer busy into entry.controller.renderCard(...)",
  );
  assert.equal(
    /entry\.controller\.renderCard\s*\(\s*state\.busy\b/.test(renderWrapperBody),
    false,
    "renderEditorTabWrapper must NEVER pass global `state.busy` into entry.controller.renderCard(...)",
  );

  // BUG 2: createPerTabViewerController must wire `onRequestCloseTab` -> `tabWorkspace.requestCloseTab(`
  const viewerFactoryStart = mainSrc.indexOf("function createPerTabViewerController(");
  assert.notEqual(viewerFactoryStart, -1, "createPerTabViewerController must exist in main.ts");
  const wikiFactoryStart = mainSrc.indexOf("function createPerTabWikiController(", viewerFactoryStart);
  assert.notEqual(wikiFactoryStart, -1, "createPerTabWikiController must follow createPerTabViewerController");
  const viewerFactoryBody = mainSrc.slice(viewerFactoryStart, wikiFactoryStart);

  assert.equal(
    /onRequestCloseTab\s*:\s*\([^)]*\)\s*=>\s*\{[\s\S]*?tabWorkspace\.requestCloseTab\s*\(/.test(
      viewerFactoryBody,
    ),
    true,
    "createPerTabViewerController must wire onRequestCloseTab to tabWorkspace.requestCloseTab(...)",
  );
});

test("[CLEANUP 3] EditorViewportController.renderCard renders strictly 1 red Close button (header Close Document) and omits duplicate Close inside .editor-save-controls", async () => {
  const dom = installFakeDom();
  try {
    const docId = "doc-cleanup3-editor";
    const ctrl = new EditorViewportController();
    await ctrl.openInEmbeddedEditor(docId, "sess-c3", () => {}, {
      watermarkRequired: true,
      ipc: {
        getDocumentWatermarkSpec: async () => ({
          document_session_id: docId,
          workspace_id: "ws-1",
          resource_id: "res-c3",
          claim_id: "claim-c3",
          access_mode: "editable",
          watermark_required: true,
          watermark_label: "CONFIDENTIAL",
          user_id: "usr-1",
          username: "alice@veil.test",
          session_id: "sess-c3",
          client_ip: "127.0.0.1",
          server_time_utc: "2026-12-09T00:00:00Z",
          server_time_utc_ms: 1_796_774_400_000,
          opened_at: "2026-12-09T00:00:00Z",
          claim_expires_at: "2099-01-01T00:00:00Z",
          server_verified: true,
        }),
        editorOpenSession: async () => ({
          document_session_id: docId,
          original_filename: "SingleClose.txt",
          virtual_path: "/SingleClose.txt",
          format: "txt",
          dirty: false,
          revision: 1,
          plaintext_bytes: 12,
          plaintext_sha256: "e".repeat(64),
          modified_at: "2026-12-09T00:00:00Z",
          content: { format: "txt", text: "Hello single close" },
          runtime: { health: "ready", active_editor_sessions: 1 },
        }),
      },
    });

    const requestedCloseIds = [];
    for (const tabbed of [true, false]) {
      const card = ctrl.renderCard(
        false,
        () => {},
        tabbed
          ? {
              onRequestCloseTab: (id) => {
                requestedCloseIds.push(id);
              },
            }
          : {},
      );

      const allButtons = card.querySelectorAll("button");
      const redCloseButtons = allButtons.filter(
        (b) => b.classList.contains("btn-danger") && /close/i.test(b.textContent),
      );
      assert.equal(
        redCloseButtons.length,
        1,
        `EditorViewportController card (tabbed=${tabbed}) must render strictly 1 red Close button`,
      );
      assert.equal(redCloseButtons[0].textContent.trim(), "Close Document");
      assert.equal(redCloseButtons[0].getAttribute("data-editor-action"), "close");

      const actionCloseButtons = card.querySelectorAll('[data-editor-action="close"]');
      assert.equal(actionCloseButtons.length, 1);

      const saveControlsBar = card.querySelector(".editor-save-controls");
      assert.ok(saveControlsBar, "Save controls bar must still be rendered");
      assert.equal(
        saveControlsBar.querySelectorAll('[data-editor-action="close"]').length,
        0,
        ".editor-save-controls must contain 0 duplicate Close buttons inside EditorViewportController",
      );
      assert.ok(
        saveControlsBar.querySelector('[data-editor-action="save"]'),
        "Save button must remain present in .editor-save-controls",
      );
      assert.ok(
        saveControlsBar.querySelector('[data-editor-action="save-rotate"]'),
        "Save & Rotate Key button must remain present in .editor-save-controls",
      );

      if (tabbed) {
        redCloseButtons[0].click();
        assert.deepEqual(requestedCloseIds, [docId]);
      }
    }
  } finally {
    dom.restore();
  }
});

test("View-Only DLP viewer tabs display 'View only' badge even when workspace owner/editor holds editable capability", () => {
  const dom = installFakeDom();
  try {
    const mgr = new TabWorkspaceManager({
      onStateChanged: () => {},
      onCloseTabConfirmed: () => {},
    });

    const pdfDesc = makeTabDesc("doc-pdf-owner", "Zero_Knowledge_Brief.pdf", {
      kind: "viewer",
      accessMode: "editable",
    });
    const pdfRefs = mgr.createDocumentTabPane(pdfDesc, document.createElement("div"));
    mgr.openOrFocusTab(pdfDesc, pdfRefs.paneEl);

    assert.equal(pdfRefs.dirtyBadgeEl.textContent, "View only");
    assert.equal(
      pdfRefs.dirtyBadgeEl.getAttribute("data-tab-dirty-state"),
      "view_only",
    );
    assert.ok(
      pdfRefs.dirtyBadgeEl.className.includes("doc-badge-view-only"),
      "viewer tabs must use doc-badge-view-only rather than Saved",
    );
  } finally {
    dom.restore();
  }
});




