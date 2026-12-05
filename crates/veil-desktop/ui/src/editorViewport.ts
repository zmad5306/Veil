import "./editorViewport.css";

import { formatIpcError } from "./ipc";
import {
  editorApplyEdit,
  editorCloseSession,
  editorHealth,
  editorOpenSession,
  type DocxDocument,
  type EditorBufferDto,
  type EditorEditOperation,
  type EditorHealthDto,
  type PptxDocument,
  type XlsxDocument,
} from "./editorIpc";

interface EditorUiState {
  activeBuffer: EditorBufferDto | null;
  pendingOpenDocumentId: string | null;
  health: EditorHealthDto | null;
  activeSheetIndex: number;
  activeSlideIndex: number;
  busy: boolean;
  notice: string | null;
  error: string | null;
}

const editorState: EditorUiState = {
  activeBuffer: null,
  pendingOpenDocumentId: null,
  health: null,
  activeSheetIndex: 0,
  activeSlideIndex: 0,
  busy: false,
  notice: null,
  error: null,
};

// Track live input/textarea elements inside the editor viewport so every close,
// lock, or session purge immediately overwrites DOM text values before unmount.
let liveInputElements: Array<HTMLInputElement | HTMLTextAreaElement> = [];
let activeSurfaceEl: HTMLElement | null = null;
// Monotonic generation bumped on every purge/wipe so late-resolving IPC promises
// can never re-hydrate decrypted plaintext after lock, logout, or close.
let purgeGeneration = 0;

function createEl<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

function trackLiveControl<T extends HTMLInputElement | HTMLTextAreaElement>(
  control: T,
): T {
  liveInputElements.push(control);
  return control;
}

function wipeTrackedDomControls(): void {
  for (const control of liveInputElements) {
    control.value = "";
  }
  liveInputElements = [];
  if (activeSurfaceEl) {
    activeSurfaceEl.replaceChildren();
    activeSurfaceEl = null;
  }
}

function columnLetters(index: number): string {
  let n = index;
  let out = "";
  while (true) {
    out = String.fromCharCode(65 + (n % 26)) + out;
    if (n < 26) {
      break;
    }
    n = Math.floor(n / 26) - 1;
  }
  return out;
}

function formatHealthLabel(health: EditorHealthDto["health"]): string {
  switch (health) {
    case "healthy":
      return "Healthy";
    case "recovering":
      return "Recovering";
    case "degraded":
      return "Degraded";
    case "starting":
      return "Starting";
    case "failed":
      return "Failed";
    case "stopped":
      return "Stopped";
  }
}

/**
 * Immediately wipes all rendered editor DOM inputs, tables, textareas, and JS buffer
 * state on close, session lock (`veil://session-locked`), or purge (`veil://session-purged`).
 */
export function wipeEditorViewportForPurge(reason?: string): void {
  purgeGeneration += 1;
  wipeTrackedDomControls();
  editorState.activeBuffer = null;
  editorState.pendingOpenDocumentId = null;
  editorState.activeSheetIndex = 0;
  editorState.activeSlideIndex = 0;
  editorState.busy = false;
  editorState.error = null;
  editorState.notice = reason
    ? `Embedded editor viewport wiped (${reason}).`
    : null;
  if (editorState.health) {
    editorState.health = {
      ...editorState.health,
      health: "stopped",
      bound_endpoint: undefined,
      pid: undefined,
      active_editor_sessions: 0,
      last_teardown_reason: reason,
    };
  }
}

/**
 * Returns the active editor document session ID, if one is mounted in the viewport.
 */
export function getActiveEditorDocumentId(): string | null {
  return editorState.activeBuffer?.document_session_id ?? null;
}

/**
 * Returns the document session ID currently awaiting `editor_open_session`, if any.
 */
export function getPendingEditorDocumentId(): string | null {
  return editorState.pendingOpenDocumentId;
}

/**
 * Refreshes live runtime health from Rust `EditorRuntimeManager`.
 */
export async function refreshEditorHealth(onRender: () => void): Promise<void> {
  const generation = purgeGeneration;
  editorState.busy = true;
  onRender();
  try {
    const health = await editorHealth();
    if (generation !== purgeGeneration) {
      return;
    }
    editorState.health = health;
    editorState.error = null;
  } catch (err) {
    if (generation !== purgeGeneration) {
      return;
    }
    editorState.error = formatIpcError(err);
  } finally {
    if (generation === purgeGeneration) {
      editorState.busy = false;
      onRender();
    }
  }
}

/**
 * Opens an active `Editable` Rust document session inside the embedded editor viewport.
 */
export async function openInEmbeddedEditor(
  documentSessionId: string,
  expectedSessionId: string | undefined,
  onRender: () => void,
): Promise<void> {
  const generation = purgeGeneration;
  editorState.pendingOpenDocumentId = documentSessionId;
  editorState.busy = true;
  editorState.error = null;
  editorState.notice = null;
  onRender();
  try {
    const buffer = await editorOpenSession({
      document_session_id: documentSessionId,
      expected_session_id: expectedSessionId,
    });
    if (
      generation !== purgeGeneration ||
      editorState.pendingOpenDocumentId !== documentSessionId
    ) {
      return;
    }
    editorState.activeBuffer = buffer;
    editorState.health = buffer.runtime;
    editorState.activeSheetIndex = 0;
    editorState.activeSlideIndex = 0;
    editorState.notice = `Loaded "${buffer.original_filename}" (.${buffer.format.toUpperCase()}) in isolated Rust editor runtime.`;
  } catch (err) {
    if (
      generation !== purgeGeneration ||
      editorState.pendingOpenDocumentId !== documentSessionId
    ) {
      return;
    }
    editorState.error = formatIpcError(err);
  } finally {
    if (
      generation === purgeGeneration &&
      editorState.pendingOpenDocumentId === documentSessionId
    ) {
      editorState.pendingOpenDocumentId = null;
      editorState.busy = false;
      onRender();
    }
  }
}

async function dispatchEdit(
  documentSessionId: string,
  operation: EditorEditOperation,
  onRender: () => void,
): Promise<void> {
  const generation = purgeGeneration;
  editorState.busy = true;
  editorState.error = null;
  onRender();
  try {
    const updated = await editorApplyEdit({
      document_session_id: documentSessionId,
      operation,
    });
    if (generation !== purgeGeneration) {
      return;
    }
    editorState.activeBuffer = updated;
    editorState.health = updated.runtime;
    editorState.notice = `Applied in-memory edit (rev #${updated.revision}, ${updated.plaintext_bytes} B).`;
  } catch (err) {
    if (generation !== purgeGeneration) {
      return;
    }
    editorState.error = formatIpcError(err);
  } finally {
    if (generation === purgeGeneration) {
      editorState.busy = false;
      onRender();
    }
  }
}

async function handleCloseEditorSession(
  documentSessionId: string,
  onRender: () => void,
): Promise<void> {
  let activeGeneration = purgeGeneration;
  editorState.busy = true;
  onRender();
  try {
    const res = await editorCloseSession({
      document_session_id: documentSessionId,
    });
    if (activeGeneration !== purgeGeneration) {
      return;
    }
    wipeEditorViewportForPurge("editor_close");
    activeGeneration = purgeGeneration;
    editorState.notice = `Closed editor session and zeroized ${res.purged_targets} Rust buffer target(s).`;
    const health = await editorHealth();
    if (activeGeneration !== purgeGeneration) {
      return;
    }
    editorState.health = health;
  } catch (err) {
    if (activeGeneration !== purgeGeneration) {
      return;
    }
    wipeEditorViewportForPurge("editor_close_error");
    activeGeneration = purgeGeneration;
    editorState.error = formatIpcError(err);
  } finally {
    if (activeGeneration === purgeGeneration) {
      editorState.busy = false;
      onRender();
    }
  }
}

function renderTxtSurface(
  buffer: EditorBufferDto,
  text: string,
  disabled: boolean,
  onRender: () => void,
): HTMLElement {
  const container = createEl("div");
  const textarea = trackLiveControl(createEl("textarea", "editor-txt-area"));
  textarea.value = text;
  textarea.spellcheck = false;
  textarea.disabled = disabled;
  textarea.setAttribute("aria-label", "Plain text document editor");
  container.appendChild(textarea);

  const footer = createEl("div", "editor-surface-footer");
  const applyBtn = createEl("button", "btn btn-primary btn-sm", "Apply Text Edit");
  applyBtn.type = "button";
  applyBtn.disabled = disabled;
  applyBtn.addEventListener("click", () => {
    void dispatchEdit(
      buffer.document_session_id,
      { op: "replace_text", text: textarea.value },
      onRender,
    );
  });
  footer.appendChild(applyBtn);
  container.appendChild(footer);
  return container;
}

function renderDocxSurface(
  buffer: EditorBufferDto,
  doc: DocxDocument,
  disabled: boolean,
  onRender: () => void,
): HTMLElement {
  const container = createEl("div", "editor-docx-list");

  doc.paragraphs.forEach((paragraph, index) => {
    const row = createEl("div", "editor-docx-row");
    const head = createEl("div", "editor-docx-row-head");
    head.appendChild(createEl("span", "mono", `Paragraph #${index + 1}`));

    const actions = createEl("div", "editor-row-actions");
    const input = trackLiveControl(createEl("textarea", "editor-docx-input"));
    input.value = paragraph;
    input.disabled = disabled;
    input.setAttribute("aria-label", `Paragraph ${index + 1}`);

    const saveBtn = createEl("button", "btn btn-primary btn-sm", "Apply");
    saveBtn.type = "button";
    saveBtn.disabled = disabled;
    saveBtn.addEventListener("click", () => {
      void dispatchEdit(
        buffer.document_session_id,
        { op: "update_docx_paragraph", index, text: input.value },
        onRender,
      );
    });
    actions.appendChild(saveBtn);

    const delBtn = createEl("button", "btn btn-danger btn-sm", "Delete");
    delBtn.type = "button";
    delBtn.disabled = disabled;
    delBtn.addEventListener("click", () => {
      void dispatchEdit(
        buffer.document_session_id,
        { op: "delete_docx_paragraph", index },
        onRender,
      );
    });
    actions.appendChild(delBtn);

    head.appendChild(actions);
    row.appendChild(head);
    row.appendChild(input);
    container.appendChild(row);
  });

  const footer = createEl("div", "editor-surface-footer");
  const addBtn = createEl("button", "btn btn-secondary btn-sm", "+ Add Paragraph");
  addBtn.type = "button";
  addBtn.disabled = disabled;
  addBtn.addEventListener("click", () => {
    void dispatchEdit(
      buffer.document_session_id,
      { op: "append_docx_paragraph", text: "" },
      onRender,
    );
  });
  footer.appendChild(addBtn);
  container.appendChild(footer);
  return container;
}

function renderXlsxSurface(
  buffer: EditorBufferDto,
  wb: XlsxDocument,
  disabled: boolean,
  onRender: () => void,
): HTMLElement {
  const container = createEl("div");
  const safeSheetIdx =
    editorState.activeSheetIndex < wb.sheets.length
      ? editorState.activeSheetIndex
      : 0;
  editorState.activeSheetIndex = safeSheetIdx;

  const tabs = createEl("div", "editor-xlsx-tabs");
  wb.sheets.forEach((sheet, idx) => {
    const cls =
      idx === safeSheetIdx
        ? "editor-tab-btn editor-tab-btn-active"
        : "editor-tab-btn";
    const tabBtn = createEl("button", cls, sheet.name);
    tabBtn.type = "button";
    tabBtn.disabled = disabled;
    tabBtn.addEventListener("click", () => {
      editorState.activeSheetIndex = idx;
      onRender();
    });
    tabs.appendChild(tabBtn);
  });

  const addForm = createEl("form", "editor-xlsx-add-form");
  const nameInput = trackLiveControl(
    createEl("input", "editor-xlsx-sheet-input"),
  );
  nameInput.type = "text";
  nameInput.placeholder = "New sheet name";
  nameInput.disabled = disabled;
  const addSheetBtn = createEl("button", "btn btn-secondary btn-sm", "+ Add Sheet");
  addSheetBtn.type = "submit";
  addSheetBtn.disabled = disabled;
  addForm.appendChild(nameInput);
  addForm.appendChild(addSheetBtn);
  addForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const sheetName = nameInput.value.trim();
    nameInput.value = "";
    if (!sheetName) {
      return;
    }
    void dispatchEdit(
      buffer.document_session_id,
      { op: "add_xlsx_sheet", name: sheetName },
      onRender,
    );
  });
  tabs.appendChild(addForm);
  container.appendChild(tabs);

  const activeSheet = wb.sheets[safeSheetIdx];
  if (!activeSheet) {
    container.appendChild(createEl("p", "empty-state", "Workbook has no sheets."));
    return container;
  }

  const rowCount = Math.max(activeSheet.rows.length + 1, 3);
  const colCount = Math.max(
    activeSheet.rows.reduce((max, row) => Math.max(max, row.length), 0) + 1,
    4,
  );

  const scroll = createEl("div", "editor-xlsx-scroll");
  const table = createEl("table", "editor-xlsx-table");
  const thead = createEl("thead");
  const headerRow = createEl("tr");
  headerRow.appendChild(createEl("th", undefined, "#"));
  for (let c = 0; c < colCount; c += 1) {
    headerRow.appendChild(createEl("th", "mono", columnLetters(c)));
  }
  thead.appendChild(headerRow);
  table.appendChild(thead);

  const tbody = createEl("tbody");
  for (let r = 0; r < rowCount; r += 1) {
    const tr = createEl("tr");
    tr.appendChild(createEl("th", "mono", String(r + 1)));
    const existingRow = activeSheet.rows[r];
    for (let c = 0; c < colCount; c += 1) {
      const td = createEl("td");
      const cellInput = trackLiveControl(createEl("input", "editor-xlsx-cell"));
      cellInput.type = "text";
      cellInput.value = existingRow?.[c] ?? "";
      cellInput.disabled = disabled;
      cellInput.setAttribute("aria-label", `${activeSheet.name} ${columnLetters(c)}${r + 1}`);
      cellInput.addEventListener("change", () => {
        void dispatchEdit(
          buffer.document_session_id,
          {
            op: "set_xlsx_cell",
            sheet_index: safeSheetIdx,
            row: r,
            col: c,
            value: cellInput.value,
          },
          onRender,
        );
      });
      td.appendChild(cellInput);
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  scroll.appendChild(table);
  container.appendChild(scroll);
  return container;
}

function renderPptxSurface(
  buffer: EditorBufferDto,
  deck: PptxDocument,
  disabled: boolean,
  onRender: () => void,
): HTMLElement {
  const layout = createEl("div", "editor-pptx-layout");
  const safeSlideIdx =
    editorState.activeSlideIndex < deck.slides.length
      ? editorState.activeSlideIndex
      : 0;
  editorState.activeSlideIndex = safeSlideIdx;

  const sidebar = createEl("div", "editor-pptx-sidebar");
  deck.slides.forEach((slide, idx) => {
    const cls =
      idx === safeSlideIdx
        ? "editor-pptx-slide-btn editor-pptx-slide-btn-active"
        : "editor-pptx-slide-btn";
    const label = slide.title.trim()
      ? `${idx + 1}. ${slide.title}`
      : `Slide ${idx + 1}`;
    const btn = createEl("button", cls, label);
    btn.type = "button";
    btn.disabled = disabled;
    btn.addEventListener("click", () => {
      editorState.activeSlideIndex = idx;
      onRender();
    });
    sidebar.appendChild(btn);
  });

  const addSlideBtn = createEl("button", "btn btn-secondary btn-sm", "+ Add Slide");
  addSlideBtn.type = "button";
  addSlideBtn.disabled = disabled;
  addSlideBtn.addEventListener("click", () => {
    editorState.activeSlideIndex = deck.slides.length;
    void dispatchEdit(
      buffer.document_session_id,
      {
        op: "add_pptx_slide",
        title: `Slide ${deck.slides.length + 1}`,
        body: "",
      },
      onRender,
    );
  });
  sidebar.appendChild(addSlideBtn);
  layout.appendChild(sidebar);

  const stage = createEl("div", "editor-pptx-stage");
  const activeSlide = deck.slides[safeSlideIdx];
  if (!activeSlide) {
    stage.appendChild(createEl("p", "empty-state", "Deck has no slides. Click + Add Slide."));
  } else {
    const titleInput = trackLiveControl(createEl("input", "editor-pptx-input"));
    titleInput.type = "text";
    titleInput.value = activeSlide.title;
    titleInput.placeholder = "Slide title";
    titleInput.disabled = disabled;
    titleInput.setAttribute("aria-label", "Slide title");
    stage.appendChild(titleInput);

    const bodyInput = trackLiveControl(createEl("textarea", "editor-pptx-body"));
    bodyInput.value = activeSlide.body;
    bodyInput.placeholder = "Slide body lines";
    bodyInput.disabled = disabled;
    bodyInput.setAttribute("aria-label", "Slide body");
    stage.appendChild(bodyInput);

    const actions = createEl("div", "editor-surface-footer");
    const delBtn = createEl("button", "btn btn-danger btn-sm", "Delete Slide");
    delBtn.type = "button";
    delBtn.disabled = disabled;
    delBtn.addEventListener("click", () => {
      void dispatchEdit(
        buffer.document_session_id,
        { op: "delete_pptx_slide", slide_index: safeSlideIdx },
        onRender,
      );
    });
    actions.appendChild(delBtn);

    const applyBtn = createEl("button", "btn btn-primary btn-sm", "Apply Slide Edit");
    applyBtn.type = "button";
    applyBtn.disabled = disabled;
    applyBtn.addEventListener("click", () => {
      void dispatchEdit(
        buffer.document_session_id,
        {
          op: "set_pptx_slide",
          slide_index: safeSlideIdx,
          title: titleInput.value,
          body: bodyInput.value,
        },
        onRender,
      );
    });
    actions.appendChild(applyBtn);
    stage.appendChild(actions);
  }

  layout.appendChild(stage);
  return layout;
}

/**
 * Renders the embedded document editor viewport card inside the Tauri desktop shell.
 *
 * Strictly obeys hardened CSP: zero `<iframe>`, zero `fetch()`, zero inline styles.
 */
export function renderEditorViewportCard(
  parentBusy: boolean,
  onRender: () => void,
): HTMLElement {
  // Deterministically scrub previously mounted DOM input/textarea values before re-render.
  wipeTrackedDomControls();

  const disabled = parentBusy || editorState.busy;
  const card = createEl("section", "card editor-card");

  const headerRow = createEl("div", "editor-header-row");
  headerRow.appendChild(
    createEl("h2", "card-title", "Embedded Document Editor Runtime (.docx, .xlsx, .pptx, .txt)"),
  );
  card.appendChild(headerRow);

  const health = editorState.activeBuffer?.runtime ?? editorState.health;
  const healthStatus = health?.health ?? "stopped";

  const statusBar = createEl("div", "editor-status-bar");
  statusBar.appendChild(
    createEl(
      "span",
      `editor-pill editor-health-${healthStatus}`,
      `Runtime: ${formatHealthLabel(healthStatus)}`,
    ),
  );

  const transportText = health?.bound_endpoint
    ? `Loopback/IPC · Network Disabled (${health.bound_endpoint})`
    : "Loopback/IPC · Network Disabled";
  statusBar.appendChild(
    createEl("span", "editor-pill editor-transport-badge", transportText),
  );

  if (health) {
    statusBar.appendChild(
      createEl(
        "span",
        "editor-pill",
        `Restarts: ${health.restart_count}/${health.max_restarts}`,
      ),
    );
  }

  const buffer = editorState.activeBuffer;
  if (buffer) {
    statusBar.appendChild(
      createEl(
        "span",
        "editor-pill editor-format-badge",
        `.${buffer.format.toUpperCase()}`,
      ),
    );
    statusBar.appendChild(
      createEl(
        "span",
        buffer.dirty
          ? "editor-pill editor-dirty-badge"
          : "editor-pill editor-clean-badge",
        buffer.dirty
          ? `Rev #${buffer.revision} · Modified in RAM`
          : `Rev #${buffer.revision} · Clean`,
      ),
    );
  }

  const toolbarActions = createEl("div", "editor-toolbar-actions");
  const healthBtn = createEl("button", "btn btn-secondary btn-sm", "Check Health");
  healthBtn.type = "button";
  healthBtn.disabled = disabled;
  healthBtn.addEventListener("click", () => {
    void refreshEditorHealth(onRender);
  });
  toolbarActions.appendChild(healthBtn);

  if (buffer) {
    const closeBtn = createEl(
      "button",
      "btn btn-danger btn-sm",
      "Close Editor & Wipe Buffer",
    );
    closeBtn.type = "button";
    closeBtn.disabled = disabled;
    closeBtn.addEventListener("click", () => {
      void handleCloseEditorSession(buffer.document_session_id, onRender);
    });
    toolbarActions.appendChild(closeBtn);
  }

  statusBar.appendChild(toolbarActions);
  card.appendChild(statusBar);

  if (editorState.notice) {
    card.appendChild(
      createEl("div", "editor-banner editor-banner-notice", editorState.notice),
    );
  }
  if (editorState.error) {
    card.appendChild(
      createEl("div", "editor-banner editor-banner-error", editorState.error),
    );
  }

  if (!buffer) {
    card.appendChild(
      createEl(
        "p",
        "empty-state",
        'Select an open Editable document (.txt, .docx, .xlsx, .pptx) and click "Open in Editor" to launch the isolated in-memory editor viewport. View-only documents are blocked fail-closed.',
      ),
    );
    return card;
  }

  card.appendChild(
    createEl(
      "p",
      "editor-meta-strip mono",
      `${buffer.virtual_path} · ${buffer.plaintext_bytes} B · sha256: ${buffer.plaintext_sha256.slice(0, 24)}… · Disk Persistence: Disabled`,
    ),
  );

  // Dedicated viewport surface container ready for #44 watermark overlay attachment.
  const surface = createEl("div", "editor-viewport-surface");
  surface.dataset["editorViewportSurface"] = "true";
  activeSurfaceEl = surface;

  switch (buffer.content.format) {
    case "txt":
      surface.appendChild(
        renderTxtSurface(buffer, buffer.content.text, disabled, onRender),
      );
      break;
    case "docx":
      surface.appendChild(
        renderDocxSurface(buffer, buffer.content, disabled, onRender),
      );
      break;
    case "xlsx":
      surface.appendChild(
        renderXlsxSurface(buffer, buffer.content, disabled, onRender),
      );
      break;
    case "pptx":
      surface.appendChild(
        renderPptxSurface(buffer, buffer.content, disabled, onRender),
      );
      break;
  }

  card.appendChild(surface);
  return card;
}
