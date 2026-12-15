/**
 * Context-aware Office Ribbon, Writer controls, Calc Formula Bar & Sheet Tabs,
 * Impress Slide Thumbnail Rail, and CSP-safe inline prompts (Story #97).
 *
 * Security & CSP Invariants:
 * - Pure DOM construction (`document.createElement` + `textContent` ONLY).
 * - ZERO `innerHTML`, ZERO `outerHTML`, ZERO `insertAdjacentHTML`, ZERO `element.style.*`,
 *   ZERO `setAttribute("style", ...)`, ZERO `window.prompt()`, ZERO `.css` imports.
 * - Every dispatched UNO command belongs strictly to `veil-lok-worker`'s allowlist.
 * - Slide thumbnails paint strictly via `CanvasRenderingContext2D.putImageData` and are
 *   cleared deterministically (`clearCanvas2d`) on every purge/fail-closed event.
 */

import { clearCanvas2d } from "./viewerDlp.ts";
import {
  isBlockedUnoCommandClient,
  type LokDocumentType,
  type PartInfo,
} from "./lokIpc.ts";

export type LokAlignState = "left" | "center" | "right" | "justify" | null;

export interface LokRibbonState {
  docType: LokDocumentType;
  bold: boolean;
  italic: boolean;
  underline: boolean;
  strikeout: boolean;
  bulletList: boolean;
  numberedList: boolean;
  wrapText: boolean;
  align: LokAlignState;
  fontFamily: string;
  fontSize: string;
  paragraphStyle: string;
  undoEnabled: boolean;
  redoEnabled: boolean;
  zoom: number;
  currentPage: number;
  totalPages: number;
  cellAddress: string;
  cellFormula: string;
  parts: PartInfo[];
  activePart: number;
}

export interface LokRibbonCallbacks {
  onDispatchUno: (command: string, argumentsJson?: string) => void;
  onZoomStep: (delta: number) => void;
  onZoomFitWidth: () => void;
  onSelectPart: (part: number) => void;
  onCommitCellFormula: (cellAddress: string | undefined, formula: string) => void;
  onPolicyNotice: (message: string) => void;
}

export const LOK_FONT_FAMILIES: readonly string[] = [
  "DejaVu Sans",
  "Liberation Sans",
  "Liberation Serif",
  "Liberation Mono",
  "Arial",
  "Calibri",
  "Times New Roman",
  "Georgia",
  "Courier New",
];

export const LOK_FONT_SIZES: readonly string[] = [
  "8",
  "9",
  "10",
  "11",
  "12",
  "14",
  "16",
  "18",
  "20",
  "24",
  "28",
  "36",
  "48",
  "72",
];

export const LOK_WRITER_STYLES: readonly { label: string; styleName: string }[] =
  [
    { label: "Normal", styleName: "Text body" },
    { label: "Title", styleName: "Title" },
    { label: "Heading 1", styleName: "Heading 1" },
    { label: "Heading 2", styleName: "Heading 2" },
    { label: "Heading 3", styleName: "Heading 3" },
  ];

export function createInitialRibbonState(
  docType: LokDocumentType = "text",
  parts: PartInfo[] = [],
  activePart = 0,
): LokRibbonState {
  return {
    docType,
    bold: false,
    italic: false,
    underline: false,
    strikeout: false,
    bulletList: false,
    numberedList: false,
    wrapText: false,
    align: "left",
    fontFamily: "Liberation Sans",
    fontSize: "11",
    paragraphStyle: "Text body",
    undoEnabled: true,
    redoEnabled: true,
    zoom: 1.0,
    currentPage: 1,
    totalPages: 1,
    cellAddress: "A1",
    cellFormula: "",
    parts: [...parts],
    activePart,
  };
}

export function hexColorToLokRgbInt(hex: string): number {
  const cleaned = hex.trim().replace(/^#/, "");
  if (!/^[0-9a-fA-F]{6}$/.test(cleaned)) {
    return 0x000000;
  }
  return Number.parseInt(cleaned, 16);
}

function parseBoolState(value: string): boolean {
  const v = value.trim().toLowerCase();
  return v === "true" || v === "1" || v === "enabled" || v === "on";
}

/**
 * Pure state-transition reducer applying a `veil://lok-state-changed` event to
 * [`LokRibbonState`]. Returns `true` if state changed.
 */
export function applyLokStateChangedToState(
  state: LokRibbonState,
  command: string,
  value: string,
): boolean {
  const cmd = command.trim();
  const val = value.trim();
  switch (cmd) {
    case ".uno:Bold":
      state.bold = parseBoolState(val);
      return true;
    case ".uno:Italic":
      state.italic = parseBoolState(val);
      return true;
    case ".uno:Underline":
      state.underline = parseBoolState(val);
      return true;
    case ".uno:Strikeout":
      state.strikeout = parseBoolState(val);
      return true;
    case ".uno:DefaultBullet":
      state.bulletList = parseBoolState(val);
      return true;
    case ".uno:DefaultNumbering":
      state.numberedList = parseBoolState(val);
      return true;
    case ".uno:WrapText":
      state.wrapText = parseBoolState(val);
      return true;
    case ".uno:LeftPara":
    case ".uno:AlignLeft":
      if (parseBoolState(val)) state.align = "left";
      return true;
    case ".uno:CenterPara":
    case ".uno:AlignHorizontalCenter":
      if (parseBoolState(val)) state.align = "center";
      return true;
    case ".uno:RightPara":
    case ".uno:AlignRight":
      if (parseBoolState(val)) state.align = "right";
      return true;
    case ".uno:JustifyPara":
    case ".uno:AlignBlock":
      if (parseBoolState(val)) state.align = "justify";
      return true;
    case ".uno:CharFontName": {
      const primary = val.split(";")[0]?.trim() ?? "";
      if (primary) {
        state.fontFamily = primary;
        return true;
      }
      return false;
    }
    case ".uno:FontHeight": {
      const parsed = Number.parseFloat(val);
      if (Number.isFinite(parsed) && parsed > 0) {
        state.fontSize = String(Math.round(parsed));
        return true;
      }
      return false;
    }
    case ".uno:StyleApply":
    case ".uno:ParaStyle": {
      const primary = val.split(";")[0]?.trim() ?? "";
      if (primary) {
        state.paragraphStyle = primary;
        return true;
      }
      return false;
    }
    case ".uno:Undo":
      state.undoEnabled = val.toLowerCase() !== "disabled";
      return true;
    case ".uno:Redo":
      state.redoEnabled = val.toLowerCase() !== "disabled";
      return true;
    default:
      return false;
  }
}

export function createLokImageData(
  ctx: CanvasRenderingContext2D,
  rgba: Uint8ClampedArray,
  width: number,
  height: number,
): ImageData {
  if (typeof ImageData === "function") {
    return new ImageData(
      rgba as Uint8ClampedArray<ArrayBuffer>,
      width,
      height,
    );
  }
  if (typeof ctx.createImageData === "function") {
    const img = ctx.createImageData(width, height);
    img.data.set(rgba);
    return img;
  }
  return {
    data: rgba as Uint8ClampedArray<ArrayBuffer>,
    width,
    height,
    colorSpace: "srgb",
  } as ImageData;
}

function el<K extends keyof HTMLElementTagNameMap>(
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

function setHidden(node: HTMLElement, hidden: boolean): void {
  if (hidden) {
    node.classList.add("lok-hidden");
  } else {
    node.classList.remove("lok-hidden");
  }
}

function setToggleButtonActive(btn: HTMLButtonElement, active: boolean): void {
  btn.setAttribute("aria-pressed", active ? "true" : "false");
  if (active) {
    btn.classList.add("lok-ribbon-btn-active");
  } else {
    btn.classList.remove("lok-ribbon-btn-active");
  }
}

type InlinePromptKind = "insert_table" | "add_sheet" | "rename_sheet" | "delete_sheet";

export class LokRibbonController {
  private readonly callbacks: LokRibbonCallbacks;
  private state: LokRibbonState = createInitialRibbonState();
  private disabled = false;
  private readOnly = false;

  readonly ribbonEl: HTMLElement;
  readonly promptHostEl: HTMLElement;
  readonly formulaBarEl: HTMLElement;
  readonly sheetTabsEl: HTMLElement;
  readonly slideRailEl: HTMLElement;

  // Shared ribbon controls
  private readonly undoBtn: HTMLButtonElement;
  private readonly redoBtn: HTMLButtonElement;
  private readonly zoomOutBtn: HTMLButtonElement;
  private readonly zoomReadoutEl: HTMLElement;
  private readonly zoomInBtn: HTMLButtonElement;
  private readonly zoomFitBtn: HTMLButtonElement;
  private readonly fontFamilySelect: HTMLSelectElement;
  private readonly fontSizeSelect: HTMLSelectElement;
  private readonly boldBtn: HTMLButtonElement;
  private readonly italicBtn: HTMLButtonElement;
  private readonly underlineBtn: HTMLButtonElement;
  private readonly strikeBtn: HTMLButtonElement;
  private readonly textColorInput: HTMLInputElement;
  private readonly highlightColorInput: HTMLInputElement;
  private readonly alignLeftBtn: HTMLButtonElement;
  private readonly alignCenterBtn: HTMLButtonElement;
  private readonly alignRightBtn: HTMLButtonElement;
  private readonly alignJustifyBtn: HTMLButtonElement;

  // Context groups
  private readonly writerGroupEl: HTMLElement;
  private readonly writerStyleSelect: HTMLSelectElement;
  private readonly bulletBtn: HTMLButtonElement;
  private readonly numberBtn: HTMLButtonElement;
  private readonly indentBtn: HTMLButtonElement;
  private readonly outdentBtn: HTMLButtonElement;
  private readonly insertTableBtn: HTMLButtonElement;
  private readonly writerPageIndicatorEl: HTMLElement;

  private readonly calcGroupEl: HTMLElement;
  private readonly numDecimalBtn: HTMLButtonElement;
  private readonly numCurrencyBtn: HTMLButtonElement;
  private readonly numPercentBtn: HTMLButtonElement;
  private readonly wrapTextBtn: HTMLButtonElement;

  private readonly impressGroupEl: HTMLElement;
  private readonly newSlideBtn: HTMLButtonElement;
  private readonly dupSlideBtn: HTMLButtonElement;
  private readonly delSlideBtn: HTMLButtonElement;
  private readonly insertTextBoxBtn: HTMLButtonElement;

  // Calc formula bar inputs
  private readonly cellAddressInput: HTMLInputElement;
  private readonly formulaInput: HTMLInputElement;
  private readonly formulaApplyBtn: HTMLButtonElement;
  private readonly formulaCancelBtn: HTMLButtonElement;

  // Calc sheet tabs container
  private readonly sheetTabListEl: HTMLElement;
  private readonly sheetActionsEl: HTMLElement;
  private readonly addSheetBtn: HTMLButtonElement;
  private readonly renameSheetBtn: HTMLButtonElement;
  private readonly deleteSheetBtn: HTMLButtonElement;

  // Impress slide rail list & canvases
  private readonly slideRailListEl: HTMLElement;
  private readonly slideThumbCanvases = new Map<number, HTMLCanvasElement>();

  private activePrompt: InlinePromptKind | null = null;
  private promptInputs: HTMLInputElement[] = [];

  constructor(callbacks: LokRibbonCallbacks) {
    this.callbacks = callbacks;

    this.ribbonEl = el("div", "lok-ribbon");
    this.ribbonEl.setAttribute("role", "toolbar");
    this.ribbonEl.setAttribute("aria-label", "Formatting Toolbar");

    this.promptHostEl = el("div", "lok-inline-prompt-host lok-hidden");

    // --- Group 1: History & Zoom ---
    const historyGroup = el("div", "lok-ribbon-group");
    this.undoBtn = this.makeBtn("Undo", "Undo", () =>
      this.dispatchUno(".uno:Undo"),
    );
    this.undoBtn.setAttribute("data-lok-cmd", ".uno:Undo");
    this.redoBtn = this.makeBtn("Redo", "Redo", () =>
      this.dispatchUno(".uno:Redo"),
    );
    this.redoBtn.setAttribute("data-lok-cmd", ".uno:Redo");

    this.zoomOutBtn = this.makeBtn("-", "Zoom Out", () =>
      this.callbacks.onZoomStep(-0.25),
    );
    this.zoomReadoutEl = el("span", "lok-zoom-readout mono", "100%");
    this.zoomInBtn = this.makeBtn("+", "Zoom In", () =>
      this.callbacks.onZoomStep(0.25),
    );
    this.zoomFitBtn = this.makeBtn("Fit Width", "Fit document width", () =>
      this.callbacks.onZoomFitWidth(),
    );

    historyGroup.appendChild(this.undoBtn);
    historyGroup.appendChild(this.redoBtn);
    historyGroup.appendChild(this.zoomOutBtn);
    historyGroup.appendChild(this.zoomReadoutEl);
    historyGroup.appendChild(this.zoomInBtn);
    historyGroup.appendChild(this.zoomFitBtn);
    this.ribbonEl.appendChild(historyGroup);

    // --- Group 2: Font & Text Formatting ---
    const fontGroup = el("div", "lok-ribbon-group");
    this.fontFamilySelect = el("select", "lok-ribbon-select");
    this.fontFamilySelect.setAttribute("aria-label", "Font Family");
    this.fontFamilySelect.setAttribute("data-lok-cmd", ".uno:CharFontName");
    for (const family of LOK_FONT_FAMILIES) {
      const opt = el("option", undefined, family);
      opt.value = family;
      this.fontFamilySelect.appendChild(opt);
    }
    this.fontFamilySelect.addEventListener("change", () => {
      const family = this.fontFamilySelect.value;
      this.state.fontFamily = family;
      this.dispatchUno(
        ".uno:CharFontName",
        JSON.stringify({
          "CharFontName.FamilyName": { type: "string", value: family },
        }),
      );
    });

    this.fontSizeSelect = el("select", "lok-ribbon-select lok-ribbon-select-sm");
    this.fontSizeSelect.setAttribute("aria-label", "Font Size");
    this.fontSizeSelect.setAttribute("data-lok-cmd", ".uno:FontHeight");
    for (const size of LOK_FONT_SIZES) {
      const opt = el("option", undefined, size);
      opt.value = size;
      this.fontSizeSelect.appendChild(opt);
    }
    this.fontSizeSelect.value = this.state.fontSize;
    this.fontSizeSelect.addEventListener("change", () => {
      const num = Number.parseFloat(this.fontSizeSelect.value);
      if (Number.isFinite(num) && num > 0) {
        this.state.fontSize = this.fontSizeSelect.value;
        this.dispatchUno(
          ".uno:FontHeight",
          JSON.stringify({
            "FontHeight.Height": { type: "float", value: num },
          }),
        );
      }
    });

    this.boldBtn = this.makeToggleBtn("B", "Bold", ".uno:Bold");
    this.italicBtn = this.makeToggleBtn("I", "Italic", ".uno:Italic");
    this.underlineBtn = this.makeToggleBtn(
      "U",
      "Underline",
      ".uno:Underline",
    );
    this.strikeBtn = this.makeToggleBtn(
      "S",
      "Strikethrough",
      ".uno:Strikeout",
    );

    const textColorWrap = el("label", "lok-color-wrap", "A");
    textColorWrap.title = "Text Color";
    this.textColorInput = el("input", "lok-color-input");
    this.textColorInput.type = "color";
    this.textColorInput.value = "#111827";
    this.textColorInput.setAttribute("aria-label", "Text Color");
    this.textColorInput.addEventListener("change", () => {
      const rgb = hexColorToLokRgbInt(this.textColorInput.value);
      this.dispatchUno(
        ".uno:Color",
        JSON.stringify({ Color: { type: "long", value: rgb } }),
      );
    });
    textColorWrap.appendChild(this.textColorInput);

    const hlColorWrap = el("label", "lok-color-wrap", "HL");
    hlColorWrap.title = "Highlight Color";
    this.highlightColorInput = el("input", "lok-color-input");
    this.highlightColorInput.type = "color";
    this.highlightColorInput.value = "#fef08a";
    this.highlightColorInput.setAttribute("aria-label", "Highlight Color");
    this.highlightColorInput.addEventListener("change", () => {
      const rgb = hexColorToLokRgbInt(this.highlightColorInput.value);
      const cmd =
        this.state.docType === "spreadsheet"
          ? ".uno:BackgroundColor"
          : ".uno:BackColor";
      const key =
        this.state.docType === "spreadsheet" ? "BackgroundColor" : "BackColor";
      this.dispatchUno(
        cmd,
        JSON.stringify({ [key]: { type: "long", value: rgb } }),
      );
    });
    hlColorWrap.appendChild(this.highlightColorInput);

    fontGroup.appendChild(this.fontFamilySelect);
    fontGroup.appendChild(this.fontSizeSelect);
    fontGroup.appendChild(this.boldBtn);
    fontGroup.appendChild(this.italicBtn);
    fontGroup.appendChild(this.underlineBtn);
    fontGroup.appendChild(this.strikeBtn);
    fontGroup.appendChild(textColorWrap);
    fontGroup.appendChild(hlColorWrap);
    this.ribbonEl.appendChild(fontGroup);

    // --- Group 3: Alignment ---
    const alignGroup = el("div", "lok-ribbon-group");
    this.alignLeftBtn = this.makeBtn("Left", "Align Left", () =>
      this.dispatchUno(
        this.state.docType === "spreadsheet" ? ".uno:AlignLeft" : ".uno:LeftPara",
      ),
    );
    this.alignLeftBtn.setAttribute("data-lok-align", "left");
    this.alignCenterBtn = this.makeBtn("Center", "Align Center", () =>
      this.dispatchUno(
        this.state.docType === "spreadsheet"
          ? ".uno:AlignHorizontalCenter"
          : ".uno:CenterPara",
      ),
    );
    this.alignCenterBtn.setAttribute("data-lok-align", "center");
    this.alignRightBtn = this.makeBtn("Right", "Align Right", () =>
      this.dispatchUno(
        this.state.docType === "spreadsheet"
          ? ".uno:AlignRight"
          : ".uno:RightPara",
      ),
    );
    this.alignRightBtn.setAttribute("data-lok-align", "right");
    this.alignJustifyBtn = this.makeBtn("Justify", "Justify", () =>
      this.dispatchUno(
        this.state.docType === "spreadsheet"
          ? ".uno:AlignBlock"
          : ".uno:JustifyPara",
      ),
    );
    this.alignJustifyBtn.setAttribute("data-lok-align", "justify");

    alignGroup.appendChild(this.alignLeftBtn);
    alignGroup.appendChild(this.alignCenterBtn);
    alignGroup.appendChild(this.alignRightBtn);
    alignGroup.appendChild(this.alignJustifyBtn);
    this.ribbonEl.appendChild(alignGroup);

    // --- Group 4: Writer (.docx) Context Group ---
    this.writerGroupEl = el("div", "lok-ribbon-group lok-ribbon-writer");
    this.writerStyleSelect = el("select", "lok-ribbon-select");
    this.writerStyleSelect.setAttribute("aria-label", "Paragraph Style");
    this.writerStyleSelect.setAttribute("data-lok-cmd", ".uno:StyleApply");
    for (const item of LOK_WRITER_STYLES) {
      const opt = el("option", undefined, item.label);
      opt.value = item.styleName;
      this.writerStyleSelect.appendChild(opt);
    }
    this.writerStyleSelect.addEventListener("change", () => {
      const styleName = this.writerStyleSelect.value;
      this.state.paragraphStyle = styleName;
      this.dispatchUno(
        ".uno:StyleApply",
        JSON.stringify({
          Style: { type: "string", value: styleName },
          FamilyName: { type: "string", value: "ParagraphStyles" },
        }),
      );
    });
    this.bulletBtn = this.makeToggleBtn(
      "Bullets",
      "Bulleted List",
      ".uno:DefaultBullet",
    );
    this.numberBtn = this.makeToggleBtn(
      "Numbered",
      "Numbered List",
      ".uno:DefaultNumbering",
    );
    this.indentBtn = this.makeBtn("Indent", "Increase Indent", () =>
      this.dispatchUno(".uno:IncrementIndent"),
    );
    this.outdentBtn = this.makeBtn("Outdent", "Decrease Indent", () =>
      this.dispatchUno(".uno:DecrementIndent"),
    );
    this.insertTableBtn = this.makeBtn("Insert Table", "Insert Table", () =>
      this.openInlinePrompt("insert_table"),
    );
    this.writerPageIndicatorEl = el(
      "span",
      "lok-page-indicator mono",
      "Page 1 / 1",
    );

    this.writerGroupEl.appendChild(this.writerStyleSelect);
    this.writerGroupEl.appendChild(this.bulletBtn);
    this.writerGroupEl.appendChild(this.numberBtn);
    this.writerGroupEl.appendChild(this.indentBtn);
    this.writerGroupEl.appendChild(this.outdentBtn);
    this.writerGroupEl.appendChild(this.insertTableBtn);
    this.writerGroupEl.appendChild(this.writerPageIndicatorEl);
    this.ribbonEl.appendChild(this.writerGroupEl);

    // --- Group 5: Calc (.xlsx) Context Group ---
    this.calcGroupEl = el("div", "lok-ribbon-group lok-ribbon-calc lok-hidden");
    this.numDecimalBtn = this.makeBtn("123", "Number Format", () =>
      this.dispatchUno(".uno:NumberFormatDecimal"),
    );
    this.numDecimalBtn.setAttribute("data-lok-cmd", ".uno:NumberFormatDecimal");
    this.numCurrencyBtn = this.makeBtn("$", "Currency Format", () =>
      this.dispatchUno(".uno:NumberFormatCurrency"),
    );
    this.numCurrencyBtn.setAttribute("data-lok-cmd", ".uno:NumberFormatCurrency");
    this.numPercentBtn = this.makeBtn("%", "Percent Format", () =>
      this.dispatchUno(".uno:NumberFormatPercent"),
    );
    this.numPercentBtn.setAttribute("data-lok-cmd", ".uno:NumberFormatPercent");
    this.wrapTextBtn = this.makeToggleBtn(
      "Wrap Text",
      "Wrap Text",
      ".uno:WrapText",
    );
    this.calcGroupEl.appendChild(this.numDecimalBtn);
    this.calcGroupEl.appendChild(this.numCurrencyBtn);
    this.calcGroupEl.appendChild(this.numPercentBtn);
    this.calcGroupEl.appendChild(this.wrapTextBtn);
    this.ribbonEl.appendChild(this.calcGroupEl);

    // --- Group 6: Impress (.pptx) Context Group ---
    this.impressGroupEl = el(
      "div",
      "lok-ribbon-group lok-ribbon-impress lok-hidden",
    );
    this.newSlideBtn = this.makeBtn("+ New Slide", "Insert Slide", () =>
      this.dispatchUno(".uno:InsertPage"),
    );
    this.newSlideBtn.setAttribute("data-lok-cmd", ".uno:InsertPage");
    this.dupSlideBtn = this.makeBtn("Duplicate Slide", "Duplicate Slide", () =>
      this.dispatchUno(".uno:DuplicatePage"),
    );
    this.dupSlideBtn.setAttribute("data-lok-cmd", ".uno:DuplicatePage");
    this.delSlideBtn = this.makeBtn("Delete Slide", "Delete Slide", () =>
      this.dispatchUno(".uno:DeletePage"),
    );
    this.delSlideBtn.setAttribute("data-lok-cmd", ".uno:DeletePage");
    this.insertTextBoxBtn = this.makeBtn(
      "Insert Text Box",
      "Insert Text Box",
      () => this.dispatchUno(".uno:InsertText"),
    );
    this.insertTextBoxBtn.setAttribute("data-lok-cmd", ".uno:InsertText");
    this.impressGroupEl.appendChild(this.newSlideBtn);
    this.impressGroupEl.appendChild(this.dupSlideBtn);
    this.impressGroupEl.appendChild(this.delSlideBtn);
    this.impressGroupEl.appendChild(this.insertTextBoxBtn);
    this.ribbonEl.appendChild(this.impressGroupEl);

    // --- Calc Formula Bar (`[Cell Address] | fx [Formula Input]`) ---
    this.formulaBarEl = el("div", "lok-formula-bar lok-hidden");
    this.formulaBarEl.setAttribute("data-lok-formula-bar", "true");

    this.cellAddressInput = el("input", "lok-cell-address-input mono");
    this.cellAddressInput.type = "text";
    this.cellAddressInput.value = "A1";
    this.cellAddressInput.setAttribute("aria-label", "Active Cell Address");
    this.cellAddressInput.setAttribute("autocomplete", "off");
    this.cellAddressInput.addEventListener("keydown", (evt: KeyboardEvent) => {
      if (this.disabled || this.readOnly) {
        evt.preventDefault();
        return;
      }
      if (evt.key === "Enter") {
        evt.preventDefault();
        const addr = this.cellAddressInput.value.trim();
        if (addr) {
          this.state.cellAddress = addr;
          this.dispatchUno(
            ".uno:GoToCell",
            JSON.stringify({ ToPoint: { type: "string", value: addr } }),
          );
        }
      }
    });

    const fxBadge = el("span", "lok-fx-badge mono", "fx");

    this.formulaInput = el("input", "lok-formula-input mono");
    this.formulaInput.type = "text";
    this.formulaInput.placeholder = "Enter value or formula (e.g. =SUM(A1:A10))";
    this.formulaInput.setAttribute("aria-label", "Cell Formula");
    this.formulaInput.setAttribute("autocomplete", "off");
    this.formulaInput.addEventListener("keydown", (evt: KeyboardEvent) => {
      if (this.disabled || this.readOnly) {
        evt.preventDefault();
        return;
      }
      if (evt.key === "Enter") {
        evt.preventDefault();
        this.commitFormulaInput();
      } else if (evt.key === "Escape") {
        evt.preventDefault();
        this.formulaInput.value = this.state.cellFormula;
      }
    });

    this.formulaApplyBtn = this.makeBtn("✓", "Apply Formula", () =>
      this.commitFormulaInput(),
    );
    this.formulaApplyBtn.setAttribute("data-lok-formula-apply", "true");
    this.formulaCancelBtn = this.makeBtn("✕", "Revert Formula", () => {
      if (this.disabled || this.readOnly) {
        return;
      }
      this.formulaInput.value = this.state.cellFormula;
    });

    this.formulaBarEl.appendChild(this.cellAddressInput);
    this.formulaBarEl.appendChild(fxBadge);
    this.formulaBarEl.appendChild(this.formulaInput);
    this.formulaBarEl.appendChild(this.formulaApplyBtn);
    this.formulaBarEl.appendChild(this.formulaCancelBtn);

    // --- Calc Bottom Sheet Tab Bar ---
    this.sheetTabsEl = el("div", "lok-sheet-tabs lok-hidden");
    this.sheetTabsEl.setAttribute("data-lok-sheet-tabs", "true");
    this.sheetTabListEl = el("div", "lok-sheet-tab-list");
    this.sheetActionsEl = el("div", "lok-sheet-tab-actions");
    this.addSheetBtn = this.makeBtn("+ Add Sheet", "Add Sheet", () =>
      this.openInlinePrompt("add_sheet"),
    );
    this.renameSheetBtn = this.makeBtn("Rename", "Rename Active Sheet", () =>
      this.openInlinePrompt("rename_sheet"),
    );
    this.deleteSheetBtn = this.makeBtn("Delete", "Delete Active Sheet", () =>
      this.openInlinePrompt("delete_sheet"),
    );
    this.sheetActionsEl.appendChild(this.addSheetBtn);
    this.sheetActionsEl.appendChild(this.renameSheetBtn);
    this.sheetActionsEl.appendChild(this.deleteSheetBtn);
    this.sheetTabsEl.appendChild(this.sheetTabListEl);
    this.sheetTabsEl.appendChild(this.sheetActionsEl);

    // --- Impress Left Slide Thumbnail Rail ---
    this.slideRailEl = el("aside", "lok-slide-rail lok-hidden");
    this.slideRailEl.setAttribute("aria-label", "Slide Thumbnails");
    this.slideRailEl.setAttribute("data-lok-slide-rail", "true");
    const railHeader = el("div", "lok-slide-rail-header", "Slides");
    this.slideRailListEl = el("div", "lok-slide-rail-list");
    this.slideRailEl.appendChild(railHeader);
    this.slideRailEl.appendChild(this.slideRailListEl);

    this.syncDomFromState();
  }

  getState(): Readonly<LokRibbonState> {
    return this.state;
  }

  configureDocument(
    docType: LokDocumentType,
    parts: PartInfo[],
    activePart: number,
  ): void {
    this.closeInlinePrompt();
    this.clearAllSlideThumbnails();
    this.state = createInitialRibbonState(docType, parts, activePart);
    this.syncDomFromState();
    this.renderSheetTabs();
    this.renderSlideRail();
  }

  applyStateChanged(command: string, value: string): void {
    if (applyLokStateChangedToState(this.state, command, value)) {
      this.syncDomFromState();
    }
  }

  syncCellAddress(address: string): void {
    this.state.cellAddress = address;
    this.cellAddressInput.value = address;
  }

  syncCellFormula(formula: string): void {
    this.state.cellFormula = formula;
    this.formulaInput.value = formula;
  }

  syncParts(parts: PartInfo[], activePart: number): void {
    this.state.parts = [...parts];
    this.state.activePart = activePart;
    this.renderSheetTabs();
    this.renderSlideRail();
    this.updateDeleteControlsDisabled();
  }

  setZoom(zoom: number): void {
    this.state.zoom = zoom;
    this.zoomReadoutEl.textContent = `${Math.round(zoom * 100)}%`;
  }

  setWriterPageIndicator(currentPage: number, totalPages: number): void {
    this.state.currentPage = Math.max(1, currentPage);
    this.state.totalPages = Math.max(1, totalPages);
    this.writerPageIndicatorEl.textContent = `Page ${this.state.currentPage} / ${this.state.totalPages}`;
  }

  paintSlideThumbnail(
    partIndex: number,
    width: number,
    height: number,
    rgba: Uint8ClampedArray,
  ): boolean {
    const canvas = this.slideThumbCanvases.get(partIndex);
    if (!canvas) {
      return false;
    }
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      return false;
    }
    const imgData = createLokImageData(ctx, rgba, width, height);
    ctx.putImageData(imgData, 0, 0);
    return true;
  }

  clearAllSlideThumbnails(): void {
    for (const canvas of this.slideThumbCanvases.values()) {
      clearCanvas2d(canvas);
    }
  }

  isReadOnly(): boolean {
    return this.readOnly;
  }

  setReadOnly(readOnly: boolean): void {
    this.readOnly = readOnly;
    if (readOnly) {
      this.closeInlinePrompt();
    }
    this.setDisabled(this.disabled);
    this.syncDomFromState();
  }

  setDisabled(disabled: boolean): void {
    this.disabled = disabled;
    const editDisabled = disabled || this.readOnly;
    const viewControls = [
      this.zoomOutBtn,
      this.zoomInBtn,
      this.zoomFitBtn,
    ];
    for (const ctrl of viewControls) {
      ctrl.disabled = disabled;
    }
    const editControls = [
      this.undoBtn,
      this.redoBtn,
      this.fontFamilySelect,
      this.fontSizeSelect,
      this.boldBtn,
      this.italicBtn,
      this.underlineBtn,
      this.strikeBtn,
      this.textColorInput,
      this.highlightColorInput,
      this.alignLeftBtn,
      this.alignCenterBtn,
      this.alignRightBtn,
      this.alignJustifyBtn,
      this.writerStyleSelect,
      this.bulletBtn,
      this.numberBtn,
      this.indentBtn,
      this.outdentBtn,
      this.insertTableBtn,
      this.numDecimalBtn,
      this.numCurrencyBtn,
      this.numPercentBtn,
      this.wrapTextBtn,
      this.newSlideBtn,
      this.dupSlideBtn,
      this.delSlideBtn,
      this.insertTextBoxBtn,
      this.cellAddressInput,
      this.formulaInput,
      this.formulaApplyBtn,
      this.formulaCancelBtn,
      this.addSheetBtn,
      this.renameSheetBtn,
      this.deleteSheetBtn,
    ];
    for (const ctrl of editControls) {
      ctrl.disabled = editDisabled;
    }
    for (const child of Array.from(this.sheetTabListEl.children)) {
      const btn = child as HTMLButtonElement;
      if ("disabled" in btn) {
        btn.disabled = disabled;
      }
    }
    for (const child of Array.from(this.slideRailListEl.children)) {
      const btn = child as HTMLButtonElement;
      if ("disabled" in btn) {
        btn.disabled = disabled;
      }
    }
    if (!disabled) {
      this.syncDomFromState();
      this.updateDeleteControlsDisabled();
    }
  }

  scrubAllInputs(): void {
    this.closeInlinePrompt();
    this.clearAllSlideThumbnails();
    this.slideThumbCanvases.clear();
    this.slideRailListEl.replaceChildren();
    this.sheetTabListEl.replaceChildren();
    this.cellAddressInput.value = "";
    this.formulaInput.value = "";
    this.state = createInitialRibbonState();
    this.readOnly = false;
    this.setDisabled(true);
  }

  private commitFormulaInput(): void {
    if (this.disabled || this.readOnly) {
      return;
    }
    const addr = this.cellAddressInput.value.trim() || undefined;
    const formula = this.formulaInput.value;
    this.state.cellFormula = formula;
    this.callbacks.onCommitCellFormula(addr, formula);
  }

  private dispatchUno(command: string, argumentsJson?: string): void {
    if (this.disabled || this.readOnly) {
      return;
    }
    if (isBlockedUnoCommandClient(command)) {
      this.callbacks.onPolicyNotice(
        "This action is disabled by your organization's security policy.",
      );
      return;
    }
    this.callbacks.onDispatchUno(command, argumentsJson);
  }

  private makeBtn(
    label: string,
    title: string,
    onClick: () => void,
  ): HTMLButtonElement {
    const btn = el("button", "btn btn-secondary btn-sm lok-ribbon-btn", label);
    btn.type = "button";
    btn.title = title;
    btn.addEventListener("click", onClick);
    return btn;
  }

  private makeToggleBtn(
    label: string,
    title: string,
    command: string,
  ): HTMLButtonElement {
    const btn = this.makeBtn(label, title, () => this.dispatchUno(command));
    btn.setAttribute("data-lok-cmd", command);
    btn.setAttribute("aria-pressed", "false");
    return btn;
  }

  private syncDomFromState(): void {
    const isWriter = this.state.docType === "text";
    const isCalc = this.state.docType === "spreadsheet";
    const isImpress = this.state.docType === "presentation";

    setHidden(this.writerGroupEl, !isWriter);
    setHidden(this.calcGroupEl, !isCalc);
    setHidden(this.impressGroupEl, !isImpress);
    setHidden(this.formulaBarEl, !isCalc);
    setHidden(this.sheetTabsEl, !isCalc);
    setHidden(this.sheetActionsEl, this.readOnly);
    setHidden(this.slideRailEl, !isImpress);

    setToggleButtonActive(this.boldBtn, this.state.bold);
    setToggleButtonActive(this.italicBtn, this.state.italic);
    setToggleButtonActive(this.underlineBtn, this.state.underline);
    setToggleButtonActive(this.strikeBtn, this.state.strikeout);
    setToggleButtonActive(this.bulletBtn, this.state.bulletList);
    setToggleButtonActive(this.numberBtn, this.state.numberedList);
    setToggleButtonActive(this.wrapTextBtn, this.state.wrapText);

    setToggleButtonActive(this.alignLeftBtn, this.state.align === "left");
    setToggleButtonActive(this.alignCenterBtn, this.state.align === "center");
    setToggleButtonActive(this.alignRightBtn, this.state.align === "right");
    setToggleButtonActive(this.alignJustifyBtn, this.state.align === "justify");

    const editDisabled = this.disabled || this.readOnly;
    this.undoBtn.disabled = editDisabled || !this.state.undoEnabled;
    this.redoBtn.disabled = editDisabled || !this.state.redoEnabled;

    if (LOK_FONT_FAMILIES.includes(this.state.fontFamily)) {
      this.fontFamilySelect.value = this.state.fontFamily;
    }
    if (LOK_FONT_SIZES.includes(this.state.fontSize)) {
      this.fontSizeSelect.value = this.state.fontSize;
    }
    if (
      LOK_WRITER_STYLES.some((s) => s.styleName === this.state.paragraphStyle)
    ) {
      this.writerStyleSelect.value = this.state.paragraphStyle;
    }

    this.zoomReadoutEl.textContent = `${Math.round(this.state.zoom * 100)}%`;
    this.writerPageIndicatorEl.textContent = `Page ${this.state.currentPage} / ${this.state.totalPages}`;
    this.updateDeleteControlsDisabled();
  }

  private updateDeleteControlsDisabled(): void {
    const canDeletePart = this.state.parts.length > 1;
    const editDisabled = this.disabled || this.readOnly;
    this.deleteSheetBtn.disabled = editDisabled || !canDeletePart;
    this.delSlideBtn.disabled = editDisabled || !canDeletePart;
  }

  private renderSheetTabs(): void {
    this.sheetTabListEl.replaceChildren();
    if (this.state.docType !== "spreadsheet") {
      return;
    }
    for (const part of this.state.parts) {
      const tab = el(
        "button",
        part.index === this.state.activePart
          ? "lok-sheet-tab lok-sheet-tab-active"
          : "lok-sheet-tab",
        part.name || `Sheet ${part.index + 1}`,
      );
      tab.type = "button";
      tab.setAttribute("data-lok-sheet-index", String(part.index));
      tab.setAttribute(
        "aria-selected",
        part.index === this.state.activePart ? "true" : "false",
      );
      tab.disabled = this.disabled;
      tab.addEventListener("click", () => {
        if (!this.disabled) {
          this.callbacks.onSelectPart(part.index);
        }
      });
      this.sheetTabListEl.appendChild(tab);
    }
  }

  private renderSlideRail(): void {
    this.clearAllSlideThumbnails();
    this.slideThumbCanvases.clear();
    this.slideRailListEl.replaceChildren();
    if (this.state.docType !== "presentation") {
      return;
    }
    for (const part of this.state.parts) {
      const card = el(
        "button",
        part.index === this.state.activePart
          ? "lok-slide-thumb lok-slide-thumb-active"
          : "lok-slide-thumb",
      );
      card.type = "button";
      card.setAttribute("data-lok-slide-index", String(part.index));
      card.disabled = this.disabled;

      const label = el(
        "span",
        "lok-slide-thumb-label",
        `${part.index + 1}. ${part.name || `Slide ${part.index + 1}`}`,
      );
      const canvas = el("canvas", "lok-slide-thumb-canvas");
      canvas.width = 160;
      canvas.height = 90;
      this.slideThumbCanvases.set(part.index, canvas);

      card.appendChild(label);
      card.appendChild(canvas);
      card.addEventListener("click", () => {
        if (!this.disabled) {
          this.callbacks.onSelectPart(part.index);
        }
      });
      this.slideRailListEl.appendChild(card);
    }
  }

  openInlinePrompt(kind: InlinePromptKind): void {
    if (this.disabled || this.readOnly) {
      return;
    }
    this.closeInlinePrompt();
    this.activePrompt = kind;
    this.promptHostEl.replaceChildren();
    setHidden(this.promptHostEl, false);

    const row = el("div", "lok-inline-prompt-row");

    if (kind === "insert_table") {
      row.appendChild(el("span", "lok-inline-prompt-label", "Insert Table:"));
      const rowsInput = el("input", "lok-inline-prompt-input lok-inline-prompt-num");
      rowsInput.type = "number";
      rowsInput.min = "1";
      rowsInput.max = "50";
      rowsInput.value = "3";
      rowsInput.setAttribute("aria-label", "Table Rows");

      const colsInput = el("input", "lok-inline-prompt-input lok-inline-prompt-num");
      colsInput.type = "number";
      colsInput.min = "1";
      colsInput.max = "20";
      colsInput.value = "3";
      colsInput.setAttribute("aria-label", "Table Columns");

      this.promptInputs = [rowsInput, colsInput];

      const confirmBtn = this.makeBtn("Insert", "Insert Table", () => {
        const rows = Math.max(
          1,
          Math.min(50, Number.parseInt(rowsInput.value, 10) || 3),
        );
        const cols = Math.max(
          1,
          Math.min(20, Number.parseInt(colsInput.value, 10) || 3),
        );
        this.closeInlinePrompt();
        this.dispatchUno(
          ".uno:InsertTable",
          JSON.stringify({
            Columns: { type: "long", value: cols },
            Rows: { type: "long", value: rows },
          }),
        );
      });
      confirmBtn.classList.add("btn-primary");
      const cancelBtn = this.makeBtn("Cancel", "Cancel", () =>
        this.closeInlinePrompt(),
      );

      row.appendChild(el("span", "lok-inline-prompt-hint", "Rows"));
      row.appendChild(rowsInput);
      row.appendChild(el("span", "lok-inline-prompt-hint", "Cols"));
      row.appendChild(colsInput);
      row.appendChild(confirmBtn);
      row.appendChild(cancelBtn);
    } else if (kind === "add_sheet" || kind === "rename_sheet") {
      const isAdd = kind === "add_sheet";
      row.appendChild(
        el(
          "span",
          "lok-inline-prompt-label",
          isAdd ? "New Sheet Name:" : "Rename Active Sheet:",
        ),
      );
      const nameInput = el("input", "lok-inline-prompt-input");
      nameInput.type = "text";
      nameInput.setAttribute("autocomplete", "off");
      nameInput.value = isAdd
        ? `Sheet${this.state.parts.length + 1}`
        : (this.state.parts[this.state.activePart]?.name ?? "");
      nameInput.setAttribute(
        "aria-label",
        isAdd ? "New Sheet Name" : "Rename Sheet Name",
      );
      this.promptInputs = [nameInput];

      const submit = (): void => {
        const name = nameInput.value.trim();
        this.closeInlinePrompt();
        if (!name) {
          return;
        }
        if (isAdd) {
          this.dispatchUno(
            ".uno:Insert",
            JSON.stringify({
              Name: { type: "string", value: name },
              Index: { type: "long", value: this.state.parts.length + 1 },
            }),
          );
        } else {
          this.dispatchUno(
            ".uno:Name",
            JSON.stringify({
              Name: { type: "string", value: name },
            }),
          );
        }
      };

      nameInput.addEventListener("keydown", (evt: KeyboardEvent) => {
        if (evt.key === "Enter") {
          evt.preventDefault();
          submit();
        } else if (evt.key === "Escape") {
          evt.preventDefault();
          this.closeInlinePrompt();
        }
      });

      const confirmBtn = this.makeBtn(
        isAdd ? "Add Sheet" : "Rename Sheet",
        isAdd ? "Confirm Add Sheet" : "Confirm Rename Sheet",
        submit,
      );
      confirmBtn.classList.add("btn-primary");
      const cancelBtn = this.makeBtn("Cancel", "Cancel", () =>
        this.closeInlinePrompt(),
      );

      row.appendChild(nameInput);
      row.appendChild(confirmBtn);
      row.appendChild(cancelBtn);
    } else if (kind === "delete_sheet") {
      const activeName =
        this.state.parts[this.state.activePart]?.name ??
        `Sheet ${this.state.activePart + 1}`;
      row.appendChild(
        el(
          "span",
          "lok-inline-prompt-label",
          `Delete sheet "${activeName}"?`,
        ),
      );
      const confirmBtn = this.makeBtn("Delete Sheet", "Confirm Delete Sheet", () => {
        const index1Based = this.state.activePart + 1;
        this.closeInlinePrompt();
        this.dispatchUno(
          ".uno:Remove",
          JSON.stringify({ Index: { type: "long", value: index1Based } }),
        );
      });
      confirmBtn.classList.add("btn-danger");
      const cancelBtn = this.makeBtn("Cancel", "Cancel", () =>
        this.closeInlinePrompt(),
      );
      row.appendChild(confirmBtn);
      row.appendChild(cancelBtn);
    }

    this.promptHostEl.appendChild(row);
  }

  closeInlinePrompt(): void {
    for (const input of this.promptInputs) {
      input.value = "";
    }
    this.promptInputs = [];
    this.activePrompt = null;
    this.promptHostEl.replaceChildren();
    setHidden(this.promptHostEl, true);
  }

  getActivePrompt(): InlinePromptKind | null {
    return this.activePrompt;
  }
}
