/**
 * Pure-DOM Inline SVG Icon & Brand Emblem Builders (Story #148).
 *
 * Security & CSP Invariants:
 * - Built strictly via `document.createElementNS` (ZERO `innerHTML`, `outerHTML`,
 *   `insertAdjacentHTML`, `.style.*`, `setAttribute("style", ...)`, or external URLs).
 * - Colors are controlled exclusively via static CSS classes (`currentColor`).
 * - Keeps the SVG XML namespace URI isolated inside this module.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

export type FileIconKind =
  | "folder"
  | "docx"
  | "xlsx"
  | "pptx"
  | "pdf"
  | "md"
  | "image"
  | "generic";

export type NavIconKind =
  | "my_files"
  | "recent"
  | "wiki"
  | "shared"
  | "shield"
  | "lock"
  | "search"
  | "plus"
  | "upload"
  | "list"
  | "grid"
  | "info"
  | "more"
  | "close"
  | "chevron_right"
  | "sun"
  | "moon"
  | "alert"
  | "settings"
  | "split_view"
  | "focus_enter"
  | "focus_exit"
  | "share"
  | "chevron_down";

function svgEl<K extends keyof SVGElementTagNameMap>(
  tag: K,
  attrs: Record<string, string>,
): SVGElementTagNameMap[K] {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) {
    node.setAttribute(key, value);
  }
  return node;
}

function createBaseSvg(
  viewBox: string,
  className: string,
  ariaLabel?: string,
): SVGSVGElement {
  const attrs: Record<string, string> = {
    viewBox,
    class: className,
    fill: "none",
    focusable: "false",
  };
  if (ariaLabel) {
    attrs.role = "img";
    attrs["aria-label"] = ariaLabel;
  } else {
    attrs["aria-hidden"] = "true";
  }
  return svgEl("svg", attrs);
}

/**
 * Crisp minimalist geometric V emblem for Veil.
 * Standalone faceted V combining a solid left arm with two crisp outlined
 * geometric layers on a shared triangular grid, styled strictly via CSS classes.
 */
export function createVeilLogoMark(sizeClass = "veil-logo-md"): SVGSVGElement {
  const svg = createBaseSvg(
    "0 0 32 32",
    `veil-logo-mark ${sizeClass}`.trim(),
    "Veil",
  );

  // Solid left arm forming the primary diagonal and crisp bottom apex
  svg.appendChild(
    svgEl("polygon", {
      points: "1.8,4.2 9.2,4.2 17.4,20.4 13.8,27.6",
      class: "veil-logo-facet-primary",
    }),
  );

  // Upper-center outlined inverted triangle facet
  svg.appendChild(
    svgEl("polygon", {
      points: "13.1,5.15 19.7,5.15 16.4,11.7",
      class: "veil-logo-facet-outline",
      "stroke-linejoin": "miter",
      "stroke-miterlimit": "4",
    }),
  );

  // Right outlined faceted wing completing the geometric V silhouette
  svg.appendChild(
    svgEl("polygon", {
      points: "23.0,5.15 29.2,5.15 21.1,21.15 17.9,14.95",
      class: "veil-logo-facet-outline",
      "stroke-linejoin": "miter",
      "stroke-miterlimit": "4",
    }),
  );

  return svg;
}

/**
 * Clean inline SVG line icons for navigation rail, command bar, and modal controls.
 */
export function createNavIcon(
  kind: NavIconKind,
  sizeClass = "veil-icon-sm",
): SVGSVGElement {
  const svg = createBaseSvg(
    "0 0 24 24",
    `veil-nav-icon veil-nav-icon-${kind} ${sizeClass}`.trim(),
  );

  const strokeAttrs = {
    stroke: "currentColor",
    "stroke-width": "1.8",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
  };

  switch (kind) {
    case "my_files":
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M3 7a2 2 0 0 1 2-2h4.6a2 2 0 0 1 1.4.6L12.6 7H19a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z",
        }),
      );
      break;
    case "recent":
      svg.appendChild(
        svgEl("circle", {
          ...strokeAttrs,
          cx: "12",
          cy: "12",
          r: "8.5",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M12 7.5V12l3 2",
        }),
      );
      break;
    case "wiki":
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M4 5.5A2.5 2.5 0 0 1 6.5 3H12v18H6.5A2.5 2.5 0 0 1 4 18.5v-13z",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M20 5.5A2.5 2.5 0 0 0 17.5 3H12v18h5.5a2.5 2.5 0 0 0 2.5-2.5v-13z",
        }),
      );
      break;
    case "shared":
      svg.appendChild(
        svgEl("circle", {
          ...strokeAttrs,
          cx: "9",
          cy: "8.5",
          r: "3",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M3.5 19a5.5 5.5 0 0 1 11 0",
        }),
      );
      svg.appendChild(
        svgEl("circle", {
          ...strokeAttrs,
          cx: "16.5",
          cy: "9.5",
          r: "2.3",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M15.5 19h5a4 4 0 0 0-3.2-3.9",
        }),
      );
      break;
    case "shield":
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M12 3l7 3v5.5c0 4.6-3 8.1-7 9.5-4-1.4-7-4.9-7-9.5V6l7-3z",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M9.2 12.2l1.9 1.9 3.8-4",
        }),
      );
      break;
    case "lock":
      svg.appendChild(
        svgEl("rect", {
          ...strokeAttrs,
          x: "5",
          y: "11",
          width: "14",
          height: "9",
          rx: "2",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M8 11V8a4 4 0 0 1 8 0v3",
        }),
      );
      break;
    case "search":
      svg.appendChild(
        svgEl("circle", {
          ...strokeAttrs,
          cx: "11",
          cy: "11",
          r: "6.5",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M16 16l4.2 4.2",
        }),
      );
      break;
    case "plus":
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M12 5v14M5 12h14",
        }),
      );
      break;
    case "upload":
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M12 15V4m0 0l-4 4m4-4l4 4",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M4 16.5v1.5a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-1.5",
        }),
      );
      break;
    case "list":
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
        }),
      );
      break;
    case "grid":
      svg.appendChild(
        svgEl("rect", {
          ...strokeAttrs,
          x: "4",
          y: "4",
          width: "6.5",
          height: "6.5",
          rx: "1.2",
        }),
      );
      svg.appendChild(
        svgEl("rect", {
          ...strokeAttrs,
          x: "13.5",
          y: "4",
          width: "6.5",
          height: "6.5",
          rx: "1.2",
        }),
      );
      svg.appendChild(
        svgEl("rect", {
          ...strokeAttrs,
          x: "4",
          y: "13.5",
          width: "6.5",
          height: "6.5",
          rx: "1.2",
        }),
      );
      svg.appendChild(
        svgEl("rect", {
          ...strokeAttrs,
          x: "13.5",
          y: "13.5",
          width: "6.5",
          height: "6.5",
          rx: "1.2",
        }),
      );
      break;
    case "info":
      svg.appendChild(
        svgEl("circle", {
          ...strokeAttrs,
          cx: "12",
          cy: "12",
          r: "8.5",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M12 11v5M12 8h.01",
        }),
      );
      break;
    case "more":
      svg.appendChild(
        svgEl("circle", {
          cx: "6",
          cy: "12",
          r: "1.6",
          fill: "currentColor",
        }),
      );
      svg.appendChild(
        svgEl("circle", {
          cx: "12",
          cy: "12",
          r: "1.6",
          fill: "currentColor",
        }),
      );
      svg.appendChild(
        svgEl("circle", {
          cx: "18",
          cy: "12",
          r: "1.6",
          fill: "currentColor",
        }),
      );
      break;
    case "close":
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M6 6l12 12M18 6L6 18",
        }),
      );
      break;
    case "chevron_right":
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M9 6l6 6-6 6",
        }),
      );
      break;
    case "sun":
      svg.appendChild(
        svgEl("circle", {
          ...strokeAttrs,
          cx: "12",
          cy: "12",
          r: "4",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M12 3v2M12 19v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M3 12h2M19 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4",
        }),
      );
      break;
    case "moon":
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M19.5 14.2A7.5 7.5 0 0 1 9.8 4.5a7.5 7.5 0 1 0 9.7 9.7z",
        }),
      );
      break;
    case "alert":
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M12 3.8l8.6 15.2a1 1 0 0 1-.9 1.5H4.3a1 1 0 0 1-.9-1.5L12 3.8z",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M12 9.5v4.5M12 17h.01",
        }),
      );
      break;
    case "settings":
      svg.appendChild(
        svgEl("circle", {
          ...strokeAttrs,
          cx: "12",
          cy: "12",
          r: "3",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-1.8-.3 1.6 1.6 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.6 1.6 0 0 0-1-1.5 1.6 1.6 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0 .3-1.8 1.6 1.6 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.6 1.6 0 0 0 1.5-1 1.6 1.6 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 1.8.3h.1a1.6 1.6 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 1 1.5 1.6 1.6 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0-.3 1.8v.1a1.6 1.6 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1z",
        }),
      );
      break;
    case "split_view":
      svg.appendChild(
        svgEl("rect", {
          ...strokeAttrs,
          x: "3.5",
          y: "4.5",
          width: "17",
          height: "15",
          rx: "2",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M12 4.5v15",
        }),
      );
      break;
    case "focus_enter":
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M14.5 4.5h5v5M9.5 19.5h-5v-5M19.5 4.5L14 10M4.5 19.5L10 14",
        }),
      );
      break;
    case "focus_exit":
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M9.5 10h-5V5M14.5 14h5v5M4.5 4.5L10 10M19.5 19.5L14 14",
        }),
      );
      break;
    case "share":
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M12 15V4m0 0l-4 4m4-4l4 4",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M5 13v5a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-5",
        }),
      );
      break;
    case "chevron_down":
      svg.appendChild(
        svgEl("path", {
          ...strokeAttrs,
          d: "M6 9l6 6 6-6",
        }),
      );
      break;
  }

  return svg;
}

/**
 * Color-coded flat SVG file-type icons styled purely via `.veil-icon-<kind>` CSS classes.
 */
export function createFileTypeIcon(
  kind: FileIconKind,
  sizeClass = "veil-file-icon-md",
): SVGSVGElement {
  const svg = createBaseSvg(
    "0 0 24 24",
    `veil-file-icon veil-icon-${kind} ${sizeClass}`.trim(),
  );

  if (kind === "folder") {
    svg.appendChild(
      svgEl("path", {
        d: "M3 6.5A2.5 2.5 0 0 1 5.5 4h3.9c.7 0 1.3.3 1.8.8l1.2 1.2H18.5A2.5 2.5 0 0 1 21 8.5v9A2.5 2.5 0 0 1 18.5 20h-13A2.5 2.5 0 0 1 3 17.5v-11z",
        fill: "currentColor",
        "fill-opacity": "0.18",
        stroke: "currentColor",
        "stroke-width": "1.6",
        "stroke-linejoin": "round",
      }),
    );
    svg.appendChild(
      svgEl("path", {
        d: "M3 9.2h18",
        stroke: "currentColor",
        "stroke-width": "1.4",
      }),
    );
    return svg;
  }

  // Base flat document sheet silhouette
  svg.appendChild(
    svgEl("path", {
      d: "M6 3.5A1.5 1.5 0 0 1 7.5 2h6.8L19 6.7V20.5a1.5 1.5 0 0 1-1.5 1.5h-10A1.5 1.5 0 0 1 6 20.5v-17z",
      fill: "currentColor",
      "fill-opacity": "0.14",
      stroke: "currentColor",
      "stroke-width": "1.5",
      "stroke-linejoin": "round",
    }),
  );
  svg.appendChild(
    svgEl("path", {
      d: "M14 2v4.5a1 1 0 0 0 1 1H19",
      stroke: "currentColor",
      "stroke-width": "1.5",
      "stroke-linejoin": "round",
    }),
  );

  switch (kind) {
    case "docx":
      svg.appendChild(
        svgEl("path", {
          d: "M8.8 11.2h6.4M8.8 14.2h6.4M8.8 17.2h4.2",
          stroke: "currentColor",
          "stroke-width": "1.6",
          "stroke-linecap": "round",
        }),
      );
      break;
    case "xlsx":
      svg.appendChild(
        svgEl("rect", {
          x: "8.6",
          y: "10.6",
          width: "6.8",
          height: "7.2",
          rx: "0.8",
          stroke: "currentColor",
          "stroke-width": "1.4",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          d: "M8.6 13.8h6.8M12 10.6v7.2",
          stroke: "currentColor",
          "stroke-width": "1.3",
        }),
      );
      break;
    case "pptx":
      svg.appendChild(
        svgEl("rect", {
          x: "8.6",
          y: "10.8",
          width: "6.8",
          height: "5",
          rx: "0.8",
          stroke: "currentColor",
          "stroke-width": "1.4",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          d: "M12 15.8v2.6M9.8 18.4h4.4",
          stroke: "currentColor",
          "stroke-width": "1.4",
          "stroke-linecap": "round",
        }),
      );
      break;
    case "pdf":
      svg.appendChild(
        svgEl("rect", {
          x: "8.2",
          y: "11.5",
          width: "7.6",
          height: "5.4",
          rx: "1",
          fill: "currentColor",
          "fill-opacity": "0.22",
          stroke: "currentColor",
          "stroke-width": "1.3",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          d: "M9.8 14.2h4.4",
          stroke: "currentColor",
          "stroke-width": "1.6",
          "stroke-linecap": "round",
        }),
      );
      break;
    case "md":
      svg.appendChild(
        svgEl("path", {
          d: "M8.6 17v-5l2.2 2.6L13 12v5M15.4 12v4.6m0 0l-1.4-1.4m1.4 1.4l1.4-1.4",
          stroke: "currentColor",
          "stroke-width": "1.45",
          "stroke-linecap": "round",
          "stroke-linejoin": "round",
        }),
      );
      break;
    case "image":
      svg.appendChild(
        svgEl("circle", {
          cx: "10.3",
          cy: "11.8",
          r: "1.1",
          fill: "currentColor",
        }),
      );
      svg.appendChild(
        svgEl("path", {
          d: "M8.4 17.4l2.3-2.6 1.8 1.9 1.6-2 1.8 2.7H8.4z",
          fill: "currentColor",
          "fill-opacity": "0.5",
        }),
      );
      break;
    case "generic":
      svg.appendChild(
        svgEl("path", {
          d: "M9 12.2h6M9 15.6h4.5",
          stroke: "currentColor",
          "stroke-width": "1.5",
          "stroke-linecap": "round",
        }),
      );
      break;
  }

  return svg;
}
