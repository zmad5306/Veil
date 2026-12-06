/**
 * Pure in-memory Nextcloud Collectives-compatible Markdown Wiki tree builder,
 * breadcrumb generator, internal link resolver, and page/subpage creation planner (#98).
 *
 * Security Invariants:
 * - Operates strictly in RAM over decrypted `WorkspaceTreeDto` entries.
 * - Zero disk I/O, zero `localStorage`/`sessionStorage`, zero DOM or CSS imports.
 * - Fails closed on path traversal (`..` escaping root), backslashes, percent-encoded
 *   traversal (`%2e`, `%2f`, `%5c`), control characters, and non-Markdown extensions.
 */

import type { CapabilityAccessMode } from "./ipc.ts";
import type {
  EffectivePermission,
  WorkspaceBrowserEntryDto,
  WorkspaceTreeDto,
} from "./workspaceBrowser.ts";

export interface WikiPageMetadata {
  title?: string;
  emoji?: string;
  tags?: string[];
  firstHeading?: string;
}

export interface WikiPageNode {
  id: string;
  folderPath: string;
  virtualPath: string | null;
  resourceId: string | null;
  opaqueBlobId: string | null;
  fileName: string | null;
  isFolderLanding: boolean;
  title: string;
  emoji?: string;
  tags: string[];
  effectivePermission: EffectivePermission;
  parentId: string | null;
  children: WikiPageNode[];
}

export interface WikiTreeIndex {
  workspaceId: string;
  workspaceName: string;
  accessMode: CapabilityAccessMode;
  rootLandingPage: WikiPageNode | null;
  roots: WikiPageNode[];
  byVirtualPath: Map<string, WikiPageNode>;
  byResourceId: Map<string, WikiPageNode>;
  byId: Map<string, WikiPageNode>;
  allPages: WikiPageNode[];
}

export interface WikiBreadcrumbItem {
  label: string;
  emoji?: string;
  virtualPath: string | null;
  resourceId: string | null;
  isCurrent: boolean;
}

export type WikiLinkResolution =
  | { resolved: true; page: WikiPageNode; fragment?: string }
  | {
      resolved: false;
      rejected?: boolean;
      reason?: string;
      suggestedVirtualPath: string;
      displayName: string;
      fragment?: string;
    };

export interface NewSubpagePlan {
  targetVirtualPath: string;
  parentVirtualPath: string;
  subpageTitle: string;
  requiresPromotion: boolean;
  promoteSourceVirtualPath?: string;
  promoteSourceResourceId?: string;
  promoteTargetVirtualPath?: string;
  initialMarkdown: string;
}

const MAX_TREE_DEPTH = 64;
const ALLOWED_MD_MIMES = new Set([
  "text/markdown",
  "text/x-markdown",
  "text/plain",
  "application/octet-stream",
]);

export function isMarkdownFilename(filenameOrPath: string): boolean {
  if (/[\u0000-\u001F\u007F-\u009F]/.test(filenameOrPath)) {
    return false;
  }
  if (filenameOrPath.includes("\\")) {
    return false;
  }
  const trimmed = filenameOrPath.trim();
  const baseName = trimmed.slice(trimmed.lastIndexOf("/") + 1).trim();
  const lastDot = baseName.lastIndexOf(".");
  if (lastDot <= 0 || lastDot === baseName.length - 1) {
    return false;
  }
  const stem = baseName.slice(0, lastDot);
  if (stem.replace(/[\s.]/g, "").length === 0) {
    return false;
  }
  const ext = baseName.slice(lastDot + 1).toLowerCase();
  return ext === "md" || ext === "markdown";
}

export function isSupportedMarkdownDocument(
  filenameOrPath: string,
  mimeHint?: string,
): boolean {
  if (!isMarkdownFilename(filenameOrPath)) {
    return false;
  }
  if (!mimeHint || mimeHint.trim().length === 0) {
    return true;
  }
  const baseMime = (mimeHint.split(";")[0] ?? "").trim().toLowerCase();
  return ALLOWED_MD_MIMES.has(baseMime);
}

export function landingPagePriority(filename: string): number | null {
  const trimmed = filename.trim();
  if (trimmed === "Readme.md") {
    return 0;
  }
  if (trimmed === "README.md") {
    return 1;
  }
  const lower = trimmed.toLowerCase();
  if (lower === "readme.md" || lower === "readme.markdown") {
    return 2;
  }
  if (lower === "index.md" || lower === "index.markdown") {
    return 3;
  }
  return null;
}

export function isFolderLandingFilename(filename: string): boolean {
  return landingPagePriority(filename) !== null;
}

export function stripMarkdownExtension(filename: string): string {
  const lower = filename.toLowerCase();
  if (lower.endsWith(".markdown") && filename.length > ".markdown".length) {
    return filename.slice(0, -".markdown".length);
  }
  if (lower.endsWith(".md") && filename.length > ".md".length) {
    return filename.slice(0, -".md".length);
  }
  return filename;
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

function percentDecodeOnceSafe(input: string): string {
  return input.replace(/%([0-9a-fA-F]{2})/g, (_m, hex) => {
    const code = Number.parseInt(String(hex), 16);
    return Number.isFinite(code) ? String.fromCharCode(code) : _m;
  });
}

function hasEncodedTraversalMultiPass(raw: string): boolean {
  if (containsEncodedTraversalOrSeparator(raw)) {
    return true;
  }
  let cur = raw;
  let converged = false;
  for (let pass = 0; pass < 4; pass += 1) {
    const decoded = percentDecodeOnceSafe(cur);
    if (
      /[\u0000-\u001F\u007F-\u009F]/.test(decoded) ||
      decoded.includes("\\") ||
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

export function normalizeWikiVirtualPath(rawPath: string): string | null {
  const trimmed = rawPath.trim();
  if (
    !trimmed ||
    /[\u0000-\u001F\u007F-\u009F]/.test(trimmed) ||
    trimmed.includes("\\") ||
    hasEncodedTraversalMultiPass(trimmed)
  ) {
    return null;
  }
  const parts = trimmed.split("/");
  const stack: string[] = [];
  for (const part of parts) {
    if (!part || part === ".") {
      continue;
    }
    if (part === "..") {
      if (stack.length === 0) {
        return null;
      }
      stack.pop();
      continue;
    }
    if (part.includes(":")) {
      return null;
    }
    stack.push(part);
  }
  if (stack.length > MAX_TREE_DEPTH + 1) {
    return null;
  }
  return stack.length === 0 ? "/" : `/${stack.join("/")}`;
}

function cmpTitle(a: string, b: string): number {
  const la = a.toLowerCase();
  const lb = b.toLowerCase();
  if (la < lb) return -1;
  if (la > lb) return 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

interface FolderBucket {
  folderPath: string;
  segmentName: string;
  landingCandidates: { priority: number; entry: WorkspaceBrowserEntryDto }[];
  leafEntries: WorkspaceBrowserEntryDto[];
  subfolders: Map<string, FolderBucket>;
}

function createFolderBucket(
  folderPath: string,
  segmentName: string,
): FolderBucket {
  return {
    folderPath,
    segmentName,
    landingCandidates: [],
    leafEntries: [],
    subfolders: new Map(),
  };
}

function applyMetadata(
  baseTitle: string,
  virtualPath: string | null,
  overrides?: Map<string, WikiPageMetadata>,
): { title: string; emoji?: string; tags: string[] } {
  if (!virtualPath || !overrides) {
    return { title: baseTitle, tags: [] };
  }
  const meta = overrides.get(virtualPath);
  if (!meta) {
    return { title: baseTitle, tags: [] };
  }
  const title =
    (meta.title && meta.title.trim()) ||
    (meta.firstHeading && meta.firstHeading.trim()) ||
    baseTitle;
  return {
    title,
    emoji: meta.emoji,
    tags: meta.tags ? [...meta.tags] : [],
  };
}

export function buildCollectivesWikiTree(
  tree: WorkspaceTreeDto,
  metadataOverrides?: Map<string, WikiPageMetadata>,
): WikiTreeIndex {
  const rootBucket = createFolderBucket("", tree.display_name);

  for (const entry of tree.entries) {
    if (!isMarkdownFilename(entry.virtual_path)) {
      continue;
    }
    const norm = normalizeWikiVirtualPath(entry.virtual_path);
    if (!norm || norm === "/") {
      continue;
    }
    const segments = norm.slice(1).split("/");
    const fileName = segments[segments.length - 1] ?? "";
    const dirSegments = segments.slice(0, -1);

    let bucket = rootBucket;
    let accPath = "";
    for (let i = 0; i < Math.min(dirSegments.length, MAX_TREE_DEPTH); i += 1) {
      const seg = dirSegments[i] ?? "";
      accPath = accPath ? `${accPath}/${seg}` : seg;
      let child = bucket.subfolders.get(seg);
      if (!child) {
        child = createFolderBucket(accPath, seg);
        bucket.subfolders.set(seg, child);
      }
      bucket = child;
    }

    const normalizedEntry: WorkspaceBrowserEntryDto =
      entry.virtual_path === norm ? entry : { ...entry, virtual_path: norm };
    const prio = landingPagePriority(fileName);
    if (prio !== null) {
      bucket.landingCandidates.push({ priority: prio, entry: normalizedEntry });
    } else {
      bucket.leafEntries.push(normalizedEntry);
    }
  }

  const byVirtualPath = new Map<string, WikiPageNode>();
  const byResourceId = new Map<string, WikiPageNode>();
  const byId = new Map<string, WikiPageNode>();
  const allPages: WikiPageNode[] = [];

  const registerNode = (node: WikiPageNode): void => {
    byId.set(node.id, node);
    if (node.virtualPath) {
      byVirtualPath.set(node.virtualPath, node);
      allPages.push(node);
    }
    if (node.resourceId) {
      byResourceId.set(node.resourceId, node);
    }
  };

  const pickLanding = (
    bucket: FolderBucket,
  ): {
    primary: WorkspaceBrowserEntryDto | null;
    extras: WorkspaceBrowserEntryDto[];
  } => {
    if (bucket.landingCandidates.length === 0) {
      return { primary: null, extras: [] };
    }
    const sorted = [...bucket.landingCandidates].sort((a, b) => {
      if (a.priority !== b.priority) {
        return a.priority - b.priority;
      }
      return cmpTitle(a.entry.virtual_path, b.entry.virtual_path);
    });
    const primary = sorted[0]?.entry ?? null;
    const extras = sorted.slice(1).map((c) => c.entry);
    return { primary, extras };
  };

  const buildBucketChildren = (
    bucket: FolderBucket,
    parentId: string | null,
  ): WikiPageNode[] => {
    const folderNodes: WikiPageNode[] = [];
    for (const sub of bucket.subfolders.values()) {
      const { primary, extras } = pickLanding(sub);
      const subLeafEntries = [...sub.leafEntries, ...extras];
      const subBucketCopy: FolderBucket = {
        ...sub,
        leafEntries: subLeafEntries,
      };
      const nodeId = primary ? primary.virtual_path : `/${sub.folderPath}`;
      const meta = applyMetadata(
        sub.segmentName,
        primary ? primary.virtual_path : null,
        metadataOverrides,
      );
      const folderNode: WikiPageNode = {
        id: nodeId,
        folderPath: sub.folderPath,
        virtualPath: primary ? primary.virtual_path : null,
        resourceId: primary?.resource_id ?? null,
        opaqueBlobId: primary?.opaque_blob_id ?? null,
        fileName: primary?.name ?? null,
        isFolderLanding: true,
        title: meta.title,
        emoji: meta.emoji,
        tags: meta.tags,
        effectivePermission:
          primary?.effective_permission ??
          (tree.access_mode === "editable" ? "edit" : "view_only"),
        parentId,
        children: [],
      };
      folderNode.children = buildBucketChildren(subBucketCopy, folderNode.id);
      registerNode(folderNode);
      folderNodes.push(folderNode);
    }
    folderNodes.sort(
      (a, b) => cmpTitle(a.title, b.title) || cmpTitle(a.id, b.id),
    );

    const leafNodes: WikiPageNode[] = [];
    for (const entry of bucket.leafEntries) {
      const baseTitle = stripMarkdownExtension(entry.name);
      const meta = applyMetadata(
        baseTitle,
        entry.virtual_path,
        metadataOverrides,
      );
      const leafNode: WikiPageNode = {
        id: entry.virtual_path,
        folderPath: bucket.folderPath,
        virtualPath: entry.virtual_path,
        resourceId: entry.resource_id ?? null,
        opaqueBlobId: entry.opaque_blob_id,
        fileName: entry.name,
        isFolderLanding: false,
        title: meta.title,
        emoji: meta.emoji,
        tags: meta.tags,
        effectivePermission: entry.effective_permission,
        parentId,
        children: [],
      };
      registerNode(leafNode);
      leafNodes.push(leafNode);
    }
    leafNodes.sort(
      (a, b) => cmpTitle(a.title, b.title) || cmpTitle(a.id, b.id),
    );

    return [...folderNodes, ...leafNodes];
  };

  const { primary: rootPrimary, extras: rootExtras } = pickLanding(rootBucket);
  rootBucket.leafEntries.push(...rootExtras);

  let rootLandingPage: WikiPageNode | null = null;
  if (rootPrimary) {
    const meta = applyMetadata(
      tree.display_name,
      rootPrimary.virtual_path,
      metadataOverrides,
    );
    rootLandingPage = {
      id: rootPrimary.virtual_path,
      folderPath: "",
      virtualPath: rootPrimary.virtual_path,
      resourceId: rootPrimary.resource_id ?? null,
      opaqueBlobId: rootPrimary.opaque_blob_id,
      fileName: rootPrimary.name,
      isFolderLanding: true,
      title: meta.title,
      emoji: meta.emoji,
      tags: meta.tags,
      effectivePermission: rootPrimary.effective_permission,
      parentId: null,
      children: [],
    };
    registerNode(rootLandingPage);
  }

  const roots = buildBucketChildren(
    rootBucket,
    rootLandingPage ? rootLandingPage.id : null,
  );
  if (rootLandingPage) {
    rootLandingPage.children = roots;
  }

  return {
    workspaceId: tree.workspace_id,
    workspaceName: tree.display_name,
    accessMode: tree.access_mode,
    rootLandingPage,
    roots,
    byVirtualPath,
    byResourceId,
    byId,
    allPages,
  };
}

export function buildBreadcrumbs(
  index: WikiTreeIndex,
  currentVirtualPath: string,
): WikiBreadcrumbItem[] {
  const norm = normalizeWikiVirtualPath(currentVirtualPath);
  const crumbs: WikiBreadcrumbItem[] = [];
  const isRootLanding =
    index.rootLandingPage !== null &&
    index.rootLandingPage.virtualPath === norm;

  crumbs.push({
    label: index.rootLandingPage?.title ?? index.workspaceName,
    emoji: index.rootLandingPage?.emoji,
    virtualPath: index.rootLandingPage?.virtualPath ?? null,
    resourceId: index.rootLandingPage?.resourceId ?? null,
    isCurrent: isRootLanding,
  });

  if (!norm || norm === "/" || isRootLanding) {
    return crumbs;
  }

  const segments = norm.slice(1).split("/");
  const leaf = segments[segments.length - 1] ?? "";
  const activeNode = index.byVirtualPath.get(norm);
  const isCurrentLanding = activeNode
    ? activeNode.isFolderLanding
    : isFolderLandingFilename(leaf);
  const dirSegments = segments.slice(0, -1);

  let accFolder = "";
  for (let i = 0; i < dirSegments.length; i += 1) {
    const seg = dirSegments[i] ?? "";
    accFolder = accFolder ? `${accFolder}/${seg}` : seg;
    const isLastDir = i + 1 === dirSegments.length;
    const folderNode = findFolderNodeByPath(index.roots, accFolder);
    const isCurrent = isLastDir && isCurrentLanding;
    crumbs.push({
      label: folderNode?.title ?? seg,
      emoji: folderNode?.emoji,
      virtualPath: isCurrent ? norm : (folderNode?.virtualPath ?? null),
      resourceId: folderNode?.resourceId ?? null,
      isCurrent,
    });
  }

  if (!isCurrentLanding) {
    const pageNode = index.byVirtualPath.get(norm);
    crumbs.push({
      label: pageNode?.title ?? stripMarkdownExtension(leaf),
      emoji: pageNode?.emoji,
      virtualPath: norm,
      resourceId: pageNode?.resourceId ?? null,
      isCurrent: true,
    });
  }

  return crumbs;
}

function findFolderNodeByPath(
  nodes: WikiPageNode[],
  folderPath: string,
): WikiPageNode | null {
  for (const node of nodes) {
    if (node.isFolderLanding && node.folderPath === folderPath) {
      return node;
    }
    const nested = findFolderNodeByPath(node.children, folderPath);
    if (nested) {
      return nested;
    }
  }
  return null;
}

export function getSubpagesForPage(
  index: WikiTreeIndex,
  currentVirtualPath: string,
): WikiPageNode[] {
  const norm = normalizeWikiVirtualPath(currentVirtualPath);
  if (!norm) {
    return [];
  }
  if (
    index.rootLandingPage &&
    index.rootLandingPage.virtualPath === norm
  ) {
    return index.roots;
  }
  const page = index.byVirtualPath.get(norm);
  if (!page || !page.isFolderLanding) {
    return [];
  }
  return page.children;
}

function resolveRelativePosixSegments(
  baseDirSegments: string[],
  rawTarget: string,
): string[] | null {
  if (
    /[\u0000-\u001F\u007F-\u009F]/.test(rawTarget) ||
    rawTarget.includes("\\") ||
    containsEncodedTraversalOrSeparator(rawTarget)
  ) {
    return null;
  }
  let cur = rawTarget;
  let converged = false;
  for (let pass = 0; pass < 4; pass += 1) {
    let next: string;
    try {
      next = decodeURIComponent(cur);
    } catch {
      return null;
    }
    if (
      /[\u0000-\u001F\u007F-\u009F]/.test(next) ||
      next.includes("\\") ||
      containsEncodedTraversalOrSeparator(next)
    ) {
      return null;
    }
    if (next === cur) {
      converged = true;
      break;
    }
    cur = next;
  }
  if (!converged) {
    let extra: string;
    try {
      extra = decodeURIComponent(cur);
    } catch {
      return null;
    }
    if (extra !== cur || containsEncodedTraversalOrSeparator(extra)) {
      return null;
    }
  }
  const decoded = cur;
  if (decoded.startsWith("//")) {
    return null;
  }

  const stack = decoded.startsWith("/") ? [] : [...baseDirSegments];
  for (const seg of decoded.split("/")) {
    if (!seg || seg === ".") {
      continue;
    }
    if (seg === "..") {
      if (stack.length === 0) {
        return null;
      }
      stack.pop();
      continue;
    }
    if (seg.includes(":")) {
      return null;
    }
    stack.push(seg);
  }
  if (stack.length > MAX_TREE_DEPTH + 1) {
    return null;
  }
  return stack;
}

function findPageCaseInsensitive(
  index: WikiTreeIndex,
  virtualPath: string,
): WikiPageNode | null {
  const exact = index.byVirtualPath.get(virtualPath);
  if (exact) {
    return exact;
  }
  const lower = virtualPath.toLowerCase();
  for (const page of index.allPages) {
    if (page.virtualPath && page.virtualPath.toLowerCase() === lower) {
      return page;
    }
  }
  return null;
}

function findLandingPageForFolder(
  index: WikiTreeIndex,
  folderPath: string,
): WikiPageNode | null {
  if (!folderPath) {
    return index.rootLandingPage;
  }
  const lower = folderPath.toLowerCase();
  const walk = (nodes: WikiPageNode[]): WikiPageNode | null => {
    for (const node of nodes) {
      if (
        node.isFolderLanding &&
        node.virtualPath &&
        node.folderPath.toLowerCase() === lower
      ) {
        return node;
      }
      const nested = walk(node.children);
      if (nested) {
        return nested;
      }
    }
    return null;
  };
  return walk(index.roots);
}

export function resolveWikiLink(
  index: WikiTreeIndex,
  currentVirtualPath: string,
  link: {
    kind: "internal_md" | "wikilink";
    target: string;
    fragment?: string;
  },
): WikiLinkResolution {
  const rawTarget = link.target.trim();
  if (!rawTarget) {
    return {
      resolved: false,
      rejected: true,
      reason: "Empty link target",
      suggestedVirtualPath: "",
      displayName: "",
    };
  }

  const normCurrent = normalizeWikiVirtualPath(currentVirtualPath) ?? "/";
  const currentSegments =
    normCurrent === "/" ? [] : normCurrent.slice(1).split("/").slice(0, -1);

  const segs = resolveRelativePosixSegments(currentSegments, rawTarget);
  if (!segs) {
    return {
      resolved: false,
      rejected: true,
      reason: "Path traversal or invalid characters rejected fail-closed",
      suggestedVirtualPath: "",
      displayName: rawTarget,
    };
  }

  if (segs.length === 0) {
    if (index.rootLandingPage) {
      return {
        resolved: true,
        page: index.rootLandingPage,
        fragment: link.fragment,
      };
    }
    return {
      resolved: false,
      suggestedVirtualPath: "/Readme.md",
      displayName: "Readme",
      fragment: link.fragment,
    };
  }

  if (segs.some((seg) => seg.trim().startsWith("."))) {
    return {
      resolved: false,
      rejected: true,
      reason: "Dotfile or leading-dot wiki path segments are forbidden",
      suggestedVirtualPath: "",
      displayName: rawTarget,
    };
  }

  const candidatePath = `/${segs.join("/")}`;
  const candidateFolder = segs.join("/");
  const lastSeg = segs[segs.length - 1] ?? "";

  // 1. Direct `.md` / `.markdown` match
  if (isMarkdownFilename(candidatePath)) {
    const hit = findPageCaseInsensitive(index, candidatePath);
    if (hit) {
      return { resolved: true, page: hit, fragment: link.fragment };
    }
    return {
      resolved: false,
      suggestedVirtualPath: candidatePath,
      displayName: stripMarkdownExtension(lastSeg),
      fragment: link.fragment,
    };
  }

  // Reject explicit non-Markdown file extensions
  const dotIdx = lastSeg.lastIndexOf(".");
  if (dotIdx > 0 && dotIdx < lastSeg.length - 1) {
    const ext = lastSeg.slice(dotIdx + 1).toLowerCase();
    if (ext !== "md" && ext !== "markdown") {
      return {
        resolved: false,
        rejected: true,
        reason: `Non-Markdown link target (.${ext}) rejected`,
        suggestedVirtualPath: "",
        displayName: lastSeg,
      };
    }
  }

  // 2. Folder landing page (`./SubFolder/` or `[[Engineering]]`)
  const folderHit = findLandingPageForFolder(index, candidateFolder);
  if (folderHit) {
    return { resolved: true, page: folderHit, fragment: link.fragment };
  }

  // 3. Relative path + `.md` / `.markdown`
  for (const ext of [".md", ".markdown"]) {
    const hit = findPageCaseInsensitive(index, `${candidatePath}${ext}`);
    if (hit) {
      return { resolved: true, page: hit, fragment: link.fragment };
    }
  }

  // 4. Wikilink workspace-root & global title/stem fallback
  if (link.kind === "wikilink") {
    const rootSegs = resolveRelativePosixSegments([], rawTarget);
    if (rootSegs && rootSegs.length > 0) {
      const rootFolder = rootSegs.join("/");
      const rootLanding = findLandingPageForFolder(index, rootFolder);
      if (rootLanding) {
        return { resolved: true, page: rootLanding, fragment: link.fragment };
      }
      const rootCandidate = `/${rootFolder}`;
      for (const ext of ["", ".md", ".markdown"]) {
        const hit = findPageCaseInsensitive(index, `${rootCandidate}${ext}`);
        if (hit) {
          return { resolved: true, page: hit, fragment: link.fragment };
        }
      }
    }

    const needle = rawTarget.replace(/^\/+|\/+$/g, "").toLowerCase();
    if (!needle.includes("/")) {
      const matches = index.allPages.filter((page) => {
        if (page.title.toLowerCase() === needle) {
          return true;
        }
        if (
          page.fileName &&
          stripMarkdownExtension(page.fileName).toLowerCase() === needle
        ) {
          return true;
        }
        if (page.isFolderLanding && page.folderPath) {
          const folderLeaf = page.folderPath.split("/").pop() ?? "";
          if (folderLeaf.toLowerCase() === needle) {
            return true;
          }
        }
        return false;
      });
      matches.sort((a, b) => {
        const pa = a.virtualPath ?? a.id;
        const pb = b.virtualPath ?? b.id;
        if (pa.length !== pb.length) {
          return pa.length - pb.length;
        }
        return cmpTitle(pa, pb);
      });
      const first = matches[0];
      if (first) {
        return { resolved: true, page: first, fragment: link.fragment };
      }
    }
  }

  const safeStem = sanitizeWikiPageFilename(lastSeg);
  const parentDir = segs.length > 1 ? `/${segs.slice(0, -1).join("/")}` : "";
  return {
    resolved: false,
    suggestedVirtualPath: `${parentDir}/${safeStem}.md`,
    displayName: safeStem,
    fragment: link.fragment,
  };
}

export function sanitizeWikiPageFilename(title: string): string {
  const cleaned = title
    .replace(/[\u0000-\u001F\u007F-\u009F]/g, "")
    .replace(/[\\/:]/g, " ")
    .replace(/\.\./g, "")
    .replace(/^\.+/, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 180);
  return cleaned || "Untitled Page";
}

export function computeNewPagePlan(
  folderPath: string,
  title: string,
): NewSubpagePlan {
  const cleanTitle = title.trim() || "Untitled Page";
  const safeStem = sanitizeWikiPageFilename(
    isMarkdownFilename(cleanTitle)
      ? stripMarkdownExtension(cleanTitle)
      : cleanTitle,
  );
  const trimmedFolder = folderPath.trim();
  let cleanFolder = "";
  if (trimmedFolder && trimmedFolder !== "/") {
    const normalizedFolder = normalizeWikiVirtualPath(
      trimmedFolder.startsWith("/") ? trimmedFolder : `/${trimmedFolder}`,
    );
    if (!normalizedFolder) {
      throw new Error(
        `Invalid wiki folder path (traversal or forbidden characters): ${folderPath}`,
      );
    }
    cleanFolder = normalizedFolder === "/" ? "" : normalizedFolder.slice(1);
  }
  const targetVirtualPath = cleanFolder
    ? `/${cleanFolder}/${safeStem}.md`
    : `/${safeStem}.md`;
  return {
    targetVirtualPath,
    parentVirtualPath: cleanFolder ? `/${cleanFolder}` : "/",
    subpageTitle: safeStem,
    requiresPromotion: false,
    initialMarkdown: `# ${cleanTitle}\n\n`,
  };
}

export function computeNewSubpagePlan(
  index: WikiTreeIndex,
  currentVirtualPath: string,
  title: string,
): NewSubpagePlan {
  const cleanTitle = title.trim() || "Untitled Subpage";
  const safeStem = sanitizeWikiPageFilename(
    isMarkdownFilename(cleanTitle)
      ? stripMarkdownExtension(cleanTitle)
      : cleanTitle,
  );
  const norm = normalizeWikiVirtualPath(currentVirtualPath) ?? "/";
  const currentPage = index.byVirtualPath.get(norm);

  if (!norm || norm === "/") {
    return computeNewPagePlan("", cleanTitle);
  }

  const segments = norm.slice(1).split("/");
  const leaf = segments[segments.length - 1] ?? "";
  const parentDir = segments.slice(0, -1).join("/");

  // If current page is ALREADY an active folder landing page (`Readme.md` / `README.md` / `index.md`),
  // create directly in its folder without promotion! Demoted `index.md` leaves still promote.
  if (currentPage ? currentPage.isFolderLanding : isFolderLandingFilename(leaf)) {
    const targetVirtualPath = parentDir
      ? `/${parentDir}/${safeStem}.md`
      : `/${safeStem}.md`;
    return {
      targetVirtualPath,
      parentVirtualPath: norm,
      subpageTitle: safeStem,
      requiresPromotion: false,
      initialMarkdown: `# ${cleanTitle}\n\n`,
    };
  }

  // Otherwise promote leaf `Folder/Guide.md` -> `Folder/Guide/Readme.md` + `Folder/Guide/<Subpage>.md`
  const stem = stripMarkdownExtension(leaf);
  const promotedFolder = parentDir ? `/${parentDir}/${stem}` : `/${stem}`;
  return {
    targetVirtualPath: `${promotedFolder}/${safeStem}.md`,
    parentVirtualPath: norm,
    subpageTitle: safeStem,
    requiresPromotion: true,
    promoteSourceVirtualPath: norm,
    promoteSourceResourceId: currentPage?.resourceId ?? undefined,
    promoteTargetVirtualPath: `${promotedFolder}/Readme.md`,
    initialMarkdown: `# ${cleanTitle}\n\n`,
  };
}
