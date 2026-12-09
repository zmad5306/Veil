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
  snapSplitRatioPercent,
  SPLIT_RATIO_STEPS,
  splitRatioClassFor,
  TabWorkspaceManager,
} from "../src/tabWorkspace.ts";
import { PrintAndDlpCoordinator } from "../src/viewerDlp.ts";
import { EditorSaveControlsController } from "../src/editorSaveControls.ts";
import { EditorViewportController } from "../src/editorViewport.ts";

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
  const tabTsRaw = fs.readFileSync(path.join(UI_ROOT, "src", "tabWorkspace.ts"), "utf8");
  const tabTs = tabTsRaw
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/.*$/gm, "");
  const tabCss = fs.readFileSync(path.join(UI_ROOT, "src", "tabWorkspace.css"), "utf8");
  const mainTs = fs.readFileSync(path.join(UI_ROOT, "src", "main.ts"), "utf8");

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

  // main.ts Wave 3 wiring checks
  assert.ok(mainTs.includes('import "./tabWorkspace.css";'));
  assert.ok(mainTs.includes("setWindowFullscreen"));
  assert.ok(mainTs.includes("new TabWorkspaceManager("));
  assert.ok(mainTs.includes("close_previous_sessions: false"));
  assert.ok(mainTs.includes("close_previous_editor_sessions: false"));
  assert.ok(mainTs.includes("getSharedPrintAndDlpCoordinator"));
  assert.ok(mainTs.includes("requiresStepUp: true"));
  assert.equal(
    /Veil Office Suite/.test(mainTs),
    false,
    "main.ts must not reintroduce technical Veil Office Suite branding",
  );

  // Frozen desktop capability must NOT grant core:window:* permissions
  const capJson = fs.readFileSync(
    path.join(DESKTOP_ROOT, "capabilities", "desktop-core.json"),
    "utf8",
  );
  assert.equal(
    /core:window:/.test(capJson),
    false,
    "capabilities/desktop-core.json must remain frozen with zero core:window:* permissions",
  );
});
