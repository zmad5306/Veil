/**
 * Pure, Deterministic Workspace Hub Domain Model (Story #148).
 *
 * Security & Testability Invariants:
 * - ZERO `.css` imports (directly importable by Node 22 native test runner).
 * - ZERO `localStorage` / `sessionStorage` / network / DOM mutations.
 * - Pure time evaluation (`nowMs` passed in) so tests are deterministic.
 * - Never fabricates nonexistent timestamps or per-file version numbers.
 */

import { describeCryptoPosture } from "./desktopSecurityGuards.ts";
import type { FileIconKind } from "./icons.ts";
import {
  BLOB_ROLLBACK_DETECTED_ERROR_MESSAGE,
  DEVICE_ROSTER_EQUIVOCATION_ERROR_MESSAGE,
  DEVICE_ROSTER_ROLLBACK_ERROR_MESSAGE,
  DEVICE_ROSTER_UNVERIFIED_ERROR_MESSAGE,
  IDENTITY_KEY_MISMATCH_ERROR_MESSAGE,
  MANIFEST_ROLLBACK_DETECTED_ERROR_MESSAGE,
  PQ_HYBRID_KEM_REQUIRED_ERROR_MESSAGE,
  SIGNED_AUTHORITY_REQUIRED_ERROR_MESSAGE,
  WKEK_COMMITMENT_INVALID_ERROR_MESSAGE,
  WORKSPACE_AUTHORITY_INVALID_ERROR_MESSAGE,
  type AppStatusDto,
  type CapabilityAccessMode,
  type DesktopSecurityPostureDto,
  type DisplayProtectionSnapshotDto,
  type OpenDocumentSessionDto,
  type SessionStateDto,
} from "./ipc.ts";
import { isMarkdownFilename } from "./markdownWikiTree.ts";
import type {
  EffectivePermission,
  PermissionReason,
  WorkspaceBrowserEntryDto,
  WorkspaceFileNodeDto,
  WorkspaceFolderNodeDto,
  WorkspaceSyncSnapshotDto,
  WorkspaceTreeDto,
  WorkspaceTreeNodeDto,
} from "./workspaceBrowser.ts";

export type { FileIconKind };

export type HubNavSection = "my_files" | "recent" | "wiki" | "shared";
export type HubViewMode = "list" | "grid";
export type HubThemeMode = "light" | "dark";
export type SettingsTabId = "security" | "devices" | "storage" | "appearance";
export type ProtectionTone = "healthy" | "warning" | "danger";

export interface HubBreadcrumbSegment {
  label: string;
  path: string;
  isCurrent: boolean;
}

export interface HubRecentEntry {
  workspaceId: string;
  resourceId: string;
  virtualPath: string;
  name: string;
  openedAtMs: number;
}

export interface HubListItem {
  key: string;
  kind: "folder" | "file";
  iconKind: FileIconKind;
  name: string;
  virtualPath: string;
  folderPath: string;
  resourceId?: string;
  opaqueBlobId?: string;
  sizeBytes: number;
  fileCount: number;
  conflictCount: number;
  mimeHint: string;
  effectivePermission: EffectivePermission;
  permissionReason: PermissionReason;
  syncStatus: string;
  hasConflict: boolean;
  isOpen: boolean;
  openDoc?: OpenDocumentSessionDto;
  modifiedText: string;
  sizeText: string;
  accessLabel: string;
  accessTooltip: string;
}

export interface FilterHubOptions {
  navSection: HubNavSection;
  currentFolderPath: string;
  searchQuery: string;
  conflictsOnly: boolean;
  openDocs: OpenDocumentSessionDto[];
  recentEntries: HubRecentEntry[];
  syncSnapshot: WorkspaceSyncSnapshotDto;
}

export interface HubAlertBanner {
  id:
    | "display_protection"
    | "sandbox_posture"
    | "csp"
    | "sync_error"
    | "sync_conflict"
    | "sync_offline"
    | "workspace_keys_stale"
    | "workspace_integrity_alert"
    | "identity_verification_alert"
    | "session_expiring";
  severity: "warning" | "error";
  message: string;
  actionLabel?: string;
  actionKind?:
    | "reverify_display"
    | "open_settings"
    | "open_devices_settings"
    | "view_conflicts"
    | "refresh_workspace_keys"
    | "refresh_session"
    | "reauthenticate";
  isDisplayProtectionBlocked?: boolean;
}

export interface ProtectionHealthInputs {
  session: SessionStateDto | null;
  status: AppStatusDto | null;
  displayProtection: DisplayProtectionSnapshotDto | null;
  securityPosture: DesktopSecurityPostureDto | null;
  syncSnapshot: WorkspaceSyncSnapshotDto;
  nowMs: number;
  sessionRefreshFailed?: boolean;
  activeTree?: WorkspaceTreeDto | null;
  workspaceVerificationAlertCode?: string | null;
}

export interface ProtectionHealthSummary {
  tone: ProtectionTone;
  label: string;
  alerts: HubAlertBanner[];
}

export interface DetailsInspectorModel {
  iconKind: FileIconKind;
  name: string;
  virtualPath: string;
  sizeText: string;
  lastEditedText: string;
  versionText: string;
  ownerWorkspaceText: string;
  accessLabel: string;
  accessTooltip: string;
  isEncrypted: true;
  syncLabel: string;
  isFolder: boolean;
  isOpen: boolean;
  resourceId?: string;
  documentSessionId?: string;
}

const IMAGE_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".webp",
  ".gif",
  ".svg",
  ".bmp",
  ".avif",
  ".heic",
  ".tif",
  ".tiff",
]);

export const SESSION_EXPIRY_WARNING_MS = 3 * 60 * 1000;
export const SESSION_AUTO_REFRESH_LEAD_MS = 2 * 60 * 1000;
export const SESSION_ACTIVITY_WINDOW_MS = 2 * 60 * 1000;
export const SESSION_AUTO_REFRESH_INTERVAL_MS = 30 * 1000;

export function normalizeFolderPath(folderPath: string): string {
  const trimmed = folderPath.trim();
  if (!trimmed || trimmed === "/") {
    return "/";
  }
  const parts = trimmed.split("/").filter((part) => part.length > 0);
  if (parts.length === 0) {
    return "/";
  }
  return `/${parts.join("/")}`;
}

export function extractParentFolder(virtualPath: string): string {
  const normalized = normalizeFolderPath(virtualPath);
  const idx = normalized.lastIndexOf("/");
  if (idx <= 0) {
    return "/";
  }
  return normalized.slice(0, idx);
}

export function classifyFileIconKind(
  name: string,
  mimeHint?: string,
  isFolder?: boolean,
): FileIconKind {
  if (isFolder) {
    return "folder";
  }
  const lower = name.trim().toLowerCase();
  const mime = (mimeHint ?? "").trim().toLowerCase();
  const dotIdx = lower.lastIndexOf(".");
  const ext = dotIdx >= 0 ? lower.slice(dotIdx) : "";

  if (
    ext === ".docx" ||
    mime ===
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
  ) {
    return "docx";
  }
  if (
    ext === ".xlsx" ||
    mime ===
      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
  ) {
    return "xlsx";
  }
  if (
    ext === ".pptx" ||
    mime ===
      "application/vnd.openxmlformats-officedocument.presentationml.presentation"
  ) {
    return "pptx";
  }
  if (ext === ".pdf" || mime === "application/pdf") {
    return "pdf";
  }
  if (ext === ".md" || ext === ".markdown" || mime === "text/markdown") {
    return "md";
  }
  if (IMAGE_EXTENSIONS.has(ext) || mime.startsWith("image/")) {
    return "image";
  }
  return "generic";
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return "—";
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatAccessLabel(
  permission: EffectivePermission | CapabilityAccessMode,
): string {
  if (permission === "edit" || permission === "editable") {
    return "Editable";
  }
  return "View only";
}

export function formatAccessTooltip(
  permission: EffectivePermission,
  reason: PermissionReason,
): string {
  if (permission === "edit") {
    return "You can view and edit this file.";
  }
  if (reason === "capability_view_only") {
    return "View only — workspace access is read-only.";
  }
  return "View only — read-only file format.";
}

export function formatFriendlySyncStatus(status: string): string {
  switch (status) {
    case "synced":
      return "Synced";
    case "syncing":
      return "Syncing";
    case "conflict":
      return "Conflict";
    case "offline":
      return "Offline";
    case "error":
      return "Sync error";
    case "missing_on_storage":
      return "Unavailable";
    case "idle":
      return "Ready";
    default:
      return "—";
  }
}

export function formatHumanDate(iso: string | undefined): string {
  if (!iso) {
    return "—";
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return "—";
  }
  const months = [
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
  ];
  const month = months[date.getUTCMonth()] ?? "Jan";
  const day = date.getUTCDate();
  const year = date.getUTCFullYear();
  const hours = String(date.getUTCHours()).padStart(2, "0");
  const minutes = String(date.getUTCMinutes()).padStart(2, "0");
  return `${month} ${day}, ${year} ${hours}:${minutes} UTC`;
}

export function formatWorkspaceShortLabel(
  workspaceId: string,
  displayName?: string,
): string {
  if (displayName && displayName.trim().length > 0) {
    return displayName.trim();
  }
  const trimmed = workspaceId.trim();
  if (trimmed.length <= 20) {
    return trimmed;
  }
  return `${trimmed.slice(0, 12)}…${trimmed.slice(-5)}`;
}

export function resolveConflictDisplayName(
  blobId: string,
  tree: WorkspaceTreeDto | null,
): string {
  if (tree) {
    const match = tree.entries.find(
      (entry) =>
        entry.opaque_blob_id === blobId ||
        entry.conflict_blobs.includes(blobId),
    );
    if (match) {
      return match.name;
    }
  }
  if (blobId.length <= 16) {
    return blobId;
  }
  return `${blobId.slice(0, 10)}…${blobId.slice(-4)}`;
}

export function buildFolderBreadcrumbs(
  workspaceDisplayName: string,
  currentFolderPath: string,
): HubBreadcrumbSegment[] {
  const normalized = normalizeFolderPath(currentFolderPath);
  const rootLabel = workspaceDisplayName.trim() || "Workspace";
  if (normalized === "/") {
    return [{ label: rootLabel, path: "/", isCurrent: true }];
  }
  const parts = normalized.split("/").filter((part) => part.length > 0);
  const segments: HubBreadcrumbSegment[] = [
    { label: rootLabel, path: "/", isCurrent: false },
  ];
  let accum = "";
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i] ?? "";
    accum = `${accum}/${part}`;
    segments.push({
      label: part,
      path: accum,
      isCurrent: i === parts.length - 1,
    });
  }
  return segments;
}

function findFolderNodeByPath(
  nodes: WorkspaceTreeNodeDto[],
  targetPath: string,
): WorkspaceFolderNodeDto | null {
  for (const node of nodes) {
    if (node.kind === "folder") {
      if (normalizeFolderPath(node.path) === targetPath) {
        return node;
      }
      const nested = findFolderNodeByPath(node.children, targetPath);
      if (nested) {
        return nested;
      }
    }
  }
  return null;
}

function splitFolderAndFiles(nodes: WorkspaceTreeNodeDto[]): {
  folders: WorkspaceFolderNodeDto[];
  files: WorkspaceFileNodeDto[];
} {
  const folders: WorkspaceFolderNodeDto[] = [];
  const files: WorkspaceFileNodeDto[] = [];
  for (const node of nodes) {
    if (node.kind === "folder") {
      folders.push(node);
    } else {
      files.push(node);
    }
  }
  folders.sort((a, b) =>
    a.name.localeCompare(b.name, undefined, { sensitivity: "base" }),
  );
  files.sort((a, b) =>
    a.name.localeCompare(b.name, undefined, { sensitivity: "base" }),
  );
  return { folders, files };
}

export function getFolderChildrenAtPath(
  tree: WorkspaceTreeDto,
  folderPath: string,
): {
  resolvedPath: string;
  folders: WorkspaceFolderNodeDto[];
  files: WorkspaceFileNodeDto[];
} {
  const normalized = normalizeFolderPath(folderPath);
  if (normalized === "/") {
    return {
      resolvedPath: "/",
      ...splitFolderAndFiles(tree.nodes),
    };
  }
  const target = findFolderNodeByPath(tree.nodes, normalized);
  if (!target) {
    return {
      resolvedPath: "/",
      ...splitFolderAndFiles(tree.nodes),
    };
  }
  return {
    resolvedPath: normalizeFolderPath(target.path),
    ...splitFolderAndFiles(target.children),
  };
}

export interface FolderHierarchyNode {
  path: string;
  label: string;
  depth: number;
  fileCount: number;
  children: FolderHierarchyNode[];
}

export type MoveDestinationBlockReason = "same_parent" | "self" | "descendant";

export interface MoveDestinationClassification {
  allowed: boolean;
  reason?: MoveDestinationBlockReason;
}

export interface FolderSubtreeCounts {
  fileCount: number;
  folderCount: number;
  totalCount: number;
}

function collectFolderHierarchyChildren(
  nodes: WorkspaceTreeNodeDto[],
  depth: number,
): FolderHierarchyNode[] {
  const { folders } = splitFolderAndFiles(nodes);
  return folders.map((folder) => ({
    path: normalizeFolderPath(folder.path),
    label: folder.name,
    depth,
    fileCount: folder.file_count,
    children: collectFolderHierarchyChildren(folder.children, depth + 1),
  }));
}

export function collectFolderHierarchy(
  tree: WorkspaceTreeDto,
): FolderHierarchyNode {
  return {
    path: "/",
    label: tree.display_name.trim() || "Workspace",
    depth: 0,
    fileCount: tree.total_files,
    children: collectFolderHierarchyChildren(tree.nodes, 1),
  };
}

export function classifyMoveDestination(
  source: { kind: "folder" | "file"; virtualPath: string },
  destinationPath: string,
): MoveDestinationClassification {
  const sourcePath = normalizeFolderPath(source.virtualPath);
  const destPath = normalizeFolderPath(destinationPath);
  if (source.kind === "folder") {
    if (sourcePath === "/" || destPath === sourcePath) {
      return { allowed: false, reason: "self" };
    }
    if (destPath.startsWith(`${sourcePath}/`)) {
      return { allowed: false, reason: "descendant" };
    }
  }
  const currentParent = extractParentFolder(sourcePath);
  if (destPath === currentParent) {
    return { allowed: false, reason: "same_parent" };
  }
  return { allowed: true };
}

function countNodesRecursive(nodes: WorkspaceTreeNodeDto[]): {
  fileCount: number;
  folderCount: number;
} {
  let fileCount = 0;
  let folderCount = 0;
  for (const node of nodes) {
    if (node.kind === "folder") {
      folderCount += 1;
      const nested = countNodesRecursive(node.children);
      fileCount += nested.fileCount;
      folderCount += nested.folderCount;
    } else {
      fileCount += 1;
    }
  }
  return { fileCount, folderCount };
}

export function countFolderSubtreeItems(
  tree: WorkspaceTreeDto,
  folderPath: string,
): FolderSubtreeCounts {
  const normalized = normalizeFolderPath(folderPath);
  if (normalized === "/") {
    const counts = countNodesRecursive(tree.nodes);
    const fileCount = Math.max(counts.fileCount, Math.max(0, tree.total_files));
    return {
      fileCount,
      folderCount: counts.folderCount,
      totalCount: fileCount + counts.folderCount,
    };
  }
  const folder = findFolderNodeByPath(tree.nodes, normalized);
  if (!folder) {
    return { fileCount: 0, folderCount: 0, totalCount: 0 };
  }
  const counts = countNodesRecursive(folder.children);
  const fileCount = Math.max(counts.fileCount, Math.max(0, folder.file_count));
  return {
    fileCount,
    folderCount: counts.folderCount,
    totalCount: fileCount + counts.folderCount,
  };
}

export function rewritePathAfterRenameOrMove(
  path: string,
  oldPrefix: string,
  newPrefix: string,
  itemKind: "folder" | "file",
): string | null {
  const normPath = normalizeFolderPath(path);
  const normOld = normalizeFolderPath(oldPrefix);
  const normNew = normalizeFolderPath(newPrefix);
  if (normOld === "/") {
    return null;
  }
  if (normPath === normOld) {
    return normNew;
  }
  if (itemKind === "folder" && normPath.startsWith(`${normOld}/`)) {
    const suffix = normPath.slice(normOld.length);
    return normNew === "/"
      ? normalizeFolderPath(suffix)
      : `${normNew}${suffix}`;
  }
  return null;
}

export function resolveSurvivingFolderPath(
  tree: WorkspaceTreeDto,
  desiredPath: string,
): string {
  let candidate = normalizeFolderPath(desiredPath);
  while (candidate !== "/") {
    if (findFolderNodeByPath(tree.nodes, candidate) !== null) {
      return candidate;
    }
    candidate = extractParentFolder(candidate);
  }
  return "/";
}

function effectiveEntrySyncStatus(
  opaqueBlobId: string,
  entrySyncStatus: string,
  syncSnapshot: WorkspaceSyncSnapshotDto,
): string {
  const live = (syncSnapshot.blob_states ?? {})[opaqueBlobId];
  if (live) {
    return live;
  }
  if (syncSnapshot.state === "offline") {
    return "offline";
  }
  return entrySyncStatus;
}

function isEntryInConflict(
  opaqueBlobId: string,
  conflictBlobs: string[],
  entrySyncStatus: string,
  syncSnapshot: WorkspaceSyncSnapshotDto,
): boolean {
  const liveStatus = effectiveEntrySyncStatus(
    opaqueBlobId,
    entrySyncStatus,
    syncSnapshot,
  );
  const activeConflicts = syncSnapshot.active_conflicts ?? {};
  if (liveStatus === "conflict") {
    return true;
  }
  if (liveStatus === "synced") {
    return Boolean(activeConflicts[opaqueBlobId]);
  }
  return conflictBlobs.length > 0 || Boolean(activeConflicts[opaqueBlobId]);
}

function buildFileHubItem(
  file: {
    name: string;
    folder_path: string;
    virtual_path: string;
    resource_id?: string;
    opaque_blob_id: string;
    size_bytes: number;
    mime_hint: string;
    effective_permission: EffectivePermission;
    permission_reason: PermissionReason;
    sync_status: string;
    conflict_blobs: string[];
  },
  openByResource: Map<string, OpenDocumentSessionDto>,
  syncSnapshot: WorkspaceSyncSnapshotDto,
): HubListItem {
  const openDoc = file.resource_id
    ? openByResource.get(file.resource_id)
    : undefined;
  const liveSync = effectiveEntrySyncStatus(
    file.opaque_blob_id,
    file.sync_status,
    syncSnapshot,
  );
  const hasConflict = isEntryInConflict(
    file.opaque_blob_id,
    file.conflict_blobs ?? [],
    file.sync_status,
    syncSnapshot,
  );
  const effectiveSize = openDoc ? openDoc.plaintext_bytes : file.size_bytes;
  const modifiedText = openDoc?.modified_at
    ? formatHumanDate(openDoc.modified_at)
    : formatFriendlySyncStatus(liveSync);
  return {
    key: `file:${file.resource_id ?? file.virtual_path}`,
    kind: "file",
    iconKind: classifyFileIconKind(file.name, file.mime_hint, false),
    name: file.name,
    virtualPath: file.virtual_path,
    folderPath: normalizeFolderPath(file.folder_path),
    resourceId: file.resource_id,
    opaqueBlobId: file.opaque_blob_id,
    sizeBytes: effectiveSize,
    fileCount: 0,
    conflictCount: hasConflict
      ? Math.max(1, (file.conflict_blobs ?? []).length)
      : 0,
    mimeHint: file.mime_hint,
    effectivePermission: file.effective_permission,
    permissionReason: file.permission_reason,
    syncStatus: liveSync,
    hasConflict,
    isOpen: Boolean(openDoc),
    openDoc,
    modifiedText,
    sizeText: formatBytes(effectiveSize),
    accessLabel: formatAccessLabel(file.effective_permission),
    accessTooltip: formatAccessTooltip(
      file.effective_permission,
      file.permission_reason,
    ),
  };
}

function buildFolderHubItem(
  folder: WorkspaceFolderNodeDto,
  tree: WorkspaceTreeDto,
): HubListItem {
  const effectivePermission: EffectivePermission =
    tree.access_mode === "editable" ? "edit" : "view_only";
  const permissionReason: PermissionReason =
    tree.access_mode === "editable"
      ? "capability_editable"
      : "capability_view_only";
  const normalizedPath = normalizeFolderPath(folder.path);
  const directSubfolderCount = folder.children.filter(
    (child) => child.kind === "folder",
  ).length;
  const sizeText =
    folder.file_count === 0 && folder.children.length === 0
      ? "Empty folder (0 items)"
      : folder.file_count === 0 && folder.children.length > 0
        ? `${directSubfolderCount || folder.children.length} ${(directSubfolderCount || folder.children.length) === 1 ? "folder" : "folders"}`
        : `${folder.file_count} item${folder.file_count === 1 ? "" : "s"}`;
  return {
    key: `folder:${normalizedPath}`,
    kind: "folder",
    iconKind: "folder",
    name: folder.name,
    virtualPath: normalizedPath,
    folderPath: extractParentFolder(normalizedPath),
    sizeBytes: 0,
    fileCount: folder.file_count,
    conflictCount: folder.conflict_count,
    mimeHint: "inode/directory",
    effectivePermission,
    permissionReason,
    syncStatus: folder.conflict_count > 0 ? "conflict" : "synced",
    hasConflict: folder.conflict_count > 0,
    isOpen: false,
    modifiedText: folder.conflict_count > 0 ? "Conflict" : "—",
    sizeText,
    accessLabel: formatAccessLabel(effectivePermission),
    accessTooltip: formatAccessTooltip(effectivePermission, permissionReason),
  };
}

function matchesSearchQuery(item: HubListItem, query: string): boolean {
  if (!query) {
    return true;
  }
  const haystack = [
    item.name,
    item.virtualPath,
    item.mimeHint,
    item.accessLabel,
    item.syncStatus,
  ]
    .join(" ")
    .toLowerCase();
  return haystack.includes(query);
}

export function filterWorkspaceHubItems(
  tree: WorkspaceTreeDto,
  options: FilterHubOptions,
): HubListItem[] {
  const query = options.searchQuery.trim().toLowerCase();
  const openByResource = new Map<string, OpenDocumentSessionDto>();
  for (const doc of options.openDocs) {
    if (doc.workspace_id === tree.workspace_id) {
      openByResource.set(doc.resource_id, doc);
    }
  }

  if (options.navSection === "my_files") {
    if (query.length === 0 && !options.conflictsOnly) {
      const { folders, files } = getFolderChildrenAtPath(
        tree,
        options.currentFolderPath,
      );
      const folderItems = folders.map((folder) =>
        buildFolderHubItem(folder, tree),
      );
      const fileItems = files.map((file) =>
        buildFileHubItem(
          {
            ...file,
            folder_path: extractParentFolder(file.virtual_path),
          },
          openByResource,
          options.syncSnapshot,
        ),
      );
      return [...folderItems, ...fileItems];
    }

    // Searching or conflict-filtering searches recursively across all files & Wiki pages.
    return tree.entries
      .map((entry) =>
        buildFileHubItem(entry, openByResource, options.syncSnapshot),
      )
      .filter((item) => {
        if (options.conflictsOnly && !item.hasConflict) {
          return false;
        }
        return matchesSearchQuery(item, query);
      })
      .sort((a, b) =>
        a.name.localeCompare(b.name, undefined, { sensitivity: "base" }),
      );
  }

  if (options.navSection === "wiki") {
    return tree.entries
      .filter(
        (entry) =>
          isMarkdownFilename(entry.virtual_path) ||
          entry.mime_hint.toLowerCase() === "text/markdown",
      )
      .map((entry) =>
        buildFileHubItem(entry, openByResource, options.syncSnapshot),
      )
      .filter((item) => {
        if (options.conflictsOnly && !item.hasConflict) {
          return false;
        }
        return matchesSearchQuery(item, query);
      })
      .sort((a, b) =>
        a.name.localeCompare(b.name, undefined, { sensitivity: "base" }),
      );
  }

  if (options.navSection === "shared") {
    const sharedEntries: WorkspaceBrowserEntryDto[] =
      tree.access_mode === "view_only"
        ? tree.entries
        : tree.entries.filter(
            (entry) => entry.permission_reason === "capability_view_only",
          );
    return sharedEntries
      .map((entry) =>
        buildFileHubItem(entry, openByResource, options.syncSnapshot),
      )
      .filter((item) => {
        if (options.conflictsOnly && !item.hasConflict) {
          return false;
        }
        return matchesSearchQuery(item, query);
      })
      .sort((a, b) =>
        a.name.localeCompare(b.name, undefined, { sensitivity: "base" }),
      );
  }

  // Recent section: currently open docs + in-memory session-opened files, newest first.
  const entryByResource = new Map<string, WorkspaceBrowserEntryDto>();
  const entryByPath = new Map<string, WorkspaceBrowserEntryDto>();
  for (const entry of tree.entries) {
    if (entry.resource_id) {
      entryByResource.set(entry.resource_id, entry);
    }
    entryByPath.set(entry.virtual_path, entry);
  }

  const ranked = new Map<string, { item: HubListItem; openedAtMs: number }>();

  for (const doc of options.openDocs) {
    if (doc.workspace_id !== tree.workspace_id) {
      continue;
    }
    const entry =
      entryByResource.get(doc.resource_id) ?? entryByPath.get(doc.virtual_path);
    const parsedMs = Date.parse(doc.opened_at);
    const openedAtMs = Number.isNaN(parsedMs) ? 0 : parsedMs;
    const item = entry
      ? buildFileHubItem(entry, openByResource, options.syncSnapshot)
      : {
          key: `file:${doc.resource_id}`,
          kind: "file" as const,
          iconKind: classifyFileIconKind(
            doc.original_filename,
            doc.mime_hint,
            false,
          ),
          name: doc.original_filename,
          virtualPath: doc.virtual_path,
          folderPath: extractParentFolder(doc.virtual_path),
          resourceId: doc.resource_id,
          sizeBytes: doc.plaintext_bytes,
          fileCount: 0,
          conflictCount: 0,
          mimeHint: doc.mime_hint,
          effectivePermission:
            doc.access_mode === "editable"
              ? ("edit" as const)
              : ("view_only" as const),
          permissionReason:
            doc.access_mode === "editable"
              ? ("capability_editable" as const)
              : ("capability_view_only" as const),
          syncStatus: "synced",
          hasConflict: false,
          isOpen: true,
          openDoc: doc,
          modifiedText: formatHumanDate(doc.modified_at),
          sizeText: formatBytes(doc.plaintext_bytes),
          accessLabel: formatAccessLabel(doc.access_mode),
          accessTooltip: formatAccessTooltip(
            doc.access_mode === "editable" ? "edit" : "view_only",
            doc.access_mode === "editable"
              ? "capability_editable"
              : "capability_view_only",
          ),
        };
    ranked.set(item.key, { item, openedAtMs });
  }

  for (const recent of options.recentEntries) {
    if (recent.workspaceId !== tree.workspace_id) {
      continue;
    }
    const entry =
      entryByResource.get(recent.resourceId) ??
      entryByPath.get(recent.virtualPath);
    if (!entry) {
      continue;
    }
    const item = buildFileHubItem(entry, openByResource, options.syncSnapshot);
    const existing = ranked.get(item.key);
    if (!existing || recent.openedAtMs > existing.openedAtMs) {
      ranked.set(item.key, { item, openedAtMs: recent.openedAtMs });
    }
  }

  return Array.from(ranked.values())
    .sort((a, b) => b.openedAtMs - a.openedAtMs)
    .map((entry) => entry.item)
    .filter((item) => {
      if (options.conflictsOnly && !item.hasConflict) {
        return false;
      }
      return matchesSearchQuery(item, query);
    });
}

export interface SilentRefreshCheckInputs {
  session: SessionStateDto | null;
  nowMs: number;
  lastUserActivityMs: number;
  refreshInFlight: boolean;
  sessionRefreshFailed?: boolean;
}

export function canRefreshSession(
  session: SessionStateDto | null,
  nowMs: number,
  sessionRefreshFailed = false,
): boolean {
  if (session?.status !== "authenticated" || sessionRefreshFailed) {
    return false;
  }
  if (session.refresh_expires_at === undefined) {
    return true;
  }
  const refreshExpiresMs = Date.parse(session.refresh_expires_at);
  return !Number.isNaN(refreshExpiresMs) && refreshExpiresMs > nowMs;
}

export function shouldAttemptSilentSessionRefresh(
  inputs: SilentRefreshCheckInputs,
): boolean {
  if (
    inputs.refreshInFlight ||
    !canRefreshSession(
      inputs.session,
      inputs.nowMs,
      Boolean(inputs.sessionRefreshFailed),
    )
  ) {
    return false;
  }
  if (
    inputs.lastUserActivityMs <= 0 ||
    inputs.nowMs < inputs.lastUserActivityMs ||
    inputs.nowMs - inputs.lastUserActivityMs > SESSION_ACTIVITY_WINDOW_MS
  ) {
    return false;
  }
  const accessIso = inputs.session?.access_expires_at;
  if (!accessIso) {
    return false;
  }
  const accessExpiresMs = Date.parse(accessIso);
  if (Number.isNaN(accessExpiresMs)) {
    return false;
  }
  return accessExpiresMs - inputs.nowMs <= SESSION_AUTO_REFRESH_LEAD_MS;
}

export function formatSessionStatusSummary(
  session: SessionStateDto | null,
  nowMs: number,
  sessionRefreshFailed = false,
): string {
  if (session?.status !== "authenticated") {
    return "Not signed in.";
  }
  const expiresMs = session.access_expires_at
    ? Date.parse(session.access_expires_at)
    : Number.NaN;
  const hasValidAccessExpiry = !Number.isNaN(expiresMs);
  if (!canRefreshSession(session, nowMs, sessionRefreshFailed)) {
    if (!hasValidAccessExpiry || expiresMs > nowMs) {
      return "Session can no longer be extended — save your work and sign in again.";
    }
    return "Session expired — sign in again to continue.";
  }
  if (!hasValidAccessExpiry) {
    return "Active.";
  }
  const remainingMs = expiresMs - nowMs;
  if (remainingMs <= 0) {
    return "Session expired — extend your session to continue.";
  }
  const mins = Math.max(1, Math.ceil(remainingMs / 60_000));
  return `Active — expires in ${mins} minute${mins === 1 ? "" : "s"}.`;
}

export function evaluateProtectionHealth(
  inputs: ProtectionHealthInputs,
): ProtectionHealthSummary {
  const alerts: HubAlertBanner[] = [];
  let hasDanger = false;
  let hasWarning = false;

  if (
    inputs.displayProtection !== null &&
    !inputs.displayProtection.sensitive_documents_allowed
  ) {
    hasDanger = true;
    alerts.push({
      id: "display_protection",
      severity: "error",
      message:
        inputs.displayProtection.denial_reason ??
        "Screen capture protection is unavailable. Open documents have been cleared from memory.",
      actionLabel: "Re-verify",
      actionKind: "reverify_display",
      isDisplayProtectionBlocked: true,
    });
  }

  if (
    inputs.securityPosture !== null &&
    !inputs.securityPosture.sandbox_compliant
  ) {
    hasDanger = true;
    alerts.push({
      id: "sandbox_posture",
      severity: "error",
      message:
        inputs.securityPosture.sandbox_denial_reason ??
        "Document process isolation is degraded on this device.",
      actionLabel: "Open Settings",
      actionKind: "open_settings",
    });
  }

  if (inputs.status !== null && !inputs.status.csp_enforced) {
    hasDanger = true;
    alerts.push({
      id: "csp",
      severity: "error",
      message: "Content protection policy is not active.",
      actionLabel: "Open Settings",
      actionKind: "open_settings",
    });
  }

  if (inputs.syncSnapshot.state === "error") {
    hasDanger = true;
    alerts.push({
      id: "sync_error",
      severity: "error",
      message:
        inputs.syncSnapshot.error_message ??
        "Workspace sync encountered an error. Check your storage connection in Settings.",
      actionLabel: "Open Settings",
      actionKind: "open_settings",
    });
  }

  const conflictCount = Object.keys(
    inputs.syncSnapshot.active_conflicts ?? {},
  ).length;
  if (inputs.syncSnapshot.state === "conflict" || conflictCount > 0) {
    hasWarning = true;
    const countLabel =
      conflictCount > 0
        ? `${conflictCount} file${conflictCount === 1 ? "" : "s"}`
        : "one or more files";
    alerts.push({
      id: "sync_conflict",
      severity: "warning",
      message: `Sync conflict detected in ${countLabel}. Review conflicting copies before editing.`,
      actionLabel: "View conflicts",
      actionKind: "view_conflicts",
    });
  } else if (inputs.syncSnapshot.state === "offline") {
    hasWarning = true;
    alerts.push({
      id: "sync_offline",
      severity: "warning",
      message:
        "Workspace sync is currently offline. Changes will sync when connectivity returns.",
    });
  }

  if (
    inputs.session?.status === "authenticated" &&
    inputs.activeTree?.wkek_stale === true
  ) {
    hasWarning = true;
    if (inputs.activeTree.caller_can_rotate_wkek === true) {
      alerts.push({
        id: "workspace_keys_stale",
        severity: "warning",
        message:
          "A device or team member was recently removed. Refresh workspace encryption keys to resume new uploads and shared edits.",
        actionLabel: "Refresh Workspace Keys",
        actionKind: "refresh_workspace_keys",
      });
    } else {
      alerts.push({
        id: "workspace_keys_stale",
        severity: "warning",
        message:
          "New uploads and shared edits are paused while a workspace admin refreshes encryption keys after a recent security change. You can still view existing files.",
      });
    }
  }

  if (inputs.session?.status === "authenticated") {
    const effectiveAlertCode =
      inputs.workspaceVerificationAlertCode ??
      inputs.activeTree?.security_alert_code ??
      null;
    const verificationBanner =
      buildVerificationIntegrityAlert(effectiveAlertCode);
    if (verificationBanner) {
      if (verificationBanner.severity === "error") {
        hasDanger = true;
      } else {
        hasWarning = true;
      }
      alerts.push(verificationBanner);
    }
  }

  const cryptoPosture = describeCryptoPosture(inputs.session, inputs.status);
  if (cryptoPosture.tone === "classical") {
    hasWarning = true;
  }

  if (inputs.session?.status === "authenticated") {
    const refreshable = canRefreshSession(
      inputs.session,
      inputs.nowMs,
      Boolean(inputs.sessionRefreshFailed),
    );
    const accessExpiresMs = inputs.session.access_expires_at
      ? Date.parse(inputs.session.access_expires_at)
      : Number.NaN;
    const hasValidAccessExpiry = !Number.isNaN(accessExpiresMs);
    const remainingMs = hasValidAccessExpiry
      ? accessExpiresMs - inputs.nowMs
      : Number.POSITIVE_INFINITY;

    if (!refreshable) {
      hasWarning = true;
      alerts.push({
        id: "session_expiring",
        severity: "warning",
        message:
          remainingMs <= 0 || !hasValidAccessExpiry
            ? "Your session has expired. Save your work or sign in again."
            : "Your session can no longer be extended. Save your work and sign in again.",
        actionLabel: "Sign In Again",
        actionKind: "reauthenticate",
      });
    } else if (hasValidAccessExpiry && remainingMs <= 0) {
      hasWarning = true;
      alerts.push({
        id: "session_expiring",
        severity: "warning",
        message:
          "Your session has expired. Extend your session or sign in again.",
        actionLabel: "Extend Session",
        actionKind: "refresh_session",
      });
    } else if (
      hasValidAccessExpiry &&
      remainingMs <= SESSION_EXPIRY_WARNING_MS
    ) {
      hasWarning = true;
      const mins = Math.max(1, Math.ceil(remainingMs / 60_000));
      alerts.push({
        id: "session_expiring",
        severity: "warning",
        message: `Your session expires in ${mins} minute${mins === 1 ? "" : "s"}. Extend your session to stay signed in.`,
        actionLabel: "Extend Session",
        actionKind: "refresh_session",
      });
    }
  }

  if (hasDanger) {
    return {
      tone: "danger",
      label: "Action needed",
      alerts,
    };
  }
  if (hasWarning) {
    return {
      tone: "warning",
      label: "Attention",
      alerts,
    };
  }
  return {
    tone: "healthy",
    label: "Protected",
    alerts: [],
  };
}

export function buildDetailsInspectorModel(
  selectedItem: HubListItem,
  tree: WorkspaceTreeDto,
  openDoc: OpenDocumentSessionDto | undefined,
  session: SessionStateDto | null,
): DetailsInspectorModel {
  const effectiveOpenDoc = openDoc ?? selectedItem.openDoc;
  const ownerWorkspaceText = session?.username
    ? `${tree.display_name} · ${session.username}`
    : tree.display_name;

  if (selectedItem.kind === "folder") {
    return {
      iconKind: "folder",
      name: selectedItem.name,
      virtualPath: selectedItem.virtualPath,
      sizeText: selectedItem.sizeText,
      lastEditedText: "—",
      versionText: `Workspace rev. ${tree.manifest_revision}`,
      ownerWorkspaceText,
      accessLabel: selectedItem.accessLabel,
      accessTooltip: selectedItem.accessTooltip,
      isEncrypted: true,
      syncLabel: formatFriendlySyncStatus(selectedItem.syncStatus),
      isFolder: true,
      isOpen: false,
    };
  }

  return {
    iconKind: selectedItem.iconKind,
    name: selectedItem.name,
    virtualPath: selectedItem.virtualPath,
    sizeText: formatBytes(
      effectiveOpenDoc ? effectiveOpenDoc.plaintext_bytes : selectedItem.sizeBytes,
    ),
    lastEditedText: effectiveOpenDoc?.modified_at
      ? formatHumanDate(effectiveOpenDoc.modified_at)
      : formatFriendlySyncStatus(selectedItem.syncStatus),
    versionText: effectiveOpenDoc
      ? `Version ${effectiveOpenDoc.document_version}`
      : `Workspace rev. ${tree.manifest_revision}`,
    ownerWorkspaceText,
    accessLabel: selectedItem.accessLabel,
    accessTooltip: selectedItem.accessTooltip,
    isEncrypted: true,
    syncLabel: formatFriendlySyncStatus(selectedItem.syncStatus),
    isFolder: false,
    isOpen: Boolean(effectiveOpenDoc),
    resourceId: selectedItem.resourceId,
    documentSessionId: effectiveOpenDoc?.document_session_id,
  };
}

export interface GlobalSearchShortcutContext {
  key: string;
  metaKey: boolean;
  ctrlKey: boolean;
  altKey?: boolean;
  shiftKey?: boolean;
  settingsModalOpen: boolean;
  jitOrContextualModalOpen?: boolean;
  lokCanvasHasFocus: boolean;
  targetTagName?: string | null;
  targetIsContentEditable?: boolean;
  targetIsHubSearchInput?: boolean;
}

export function shouldTriggerHubSearchShortcut(
  ctx: GlobalSearchShortcutContext,
): boolean {
  if (
    !(ctx.metaKey || ctx.ctrlKey) ||
    ctx.altKey ||
    ctx.shiftKey ||
    ctx.key.toLowerCase() !== "k"
  ) {
    return false;
  }
  if (
    ctx.settingsModalOpen ||
    ctx.jitOrContextualModalOpen ||
    ctx.lokCanvasHasFocus
  ) {
    return false;
  }
  const tag = (ctx.targetTagName ?? "").toUpperCase();
  const isEditableTarget =
    tag === "TEXTAREA" ||
    Boolean(ctx.targetIsContentEditable) ||
    (tag === "INPUT" && !ctx.targetIsHubSearchInput);
  return !isEditableTarget;
}

export interface SettingsTabSwitchDeps {
  getCurrentTab: () => SettingsTabId;
  setCurrentTab: (next: SettingsTabId) => void;
  clearAuthSecretInputs: () => void;
  render: () => void;
}

export function switchSettingsModalTab(
  nextTab: SettingsTabId,
  deps: SettingsTabSwitchDeps,
): boolean {
  if (deps.getCurrentTab() === nextTab) {
    return false;
  }
  deps.clearAuthSecretInputs();
  deps.setCurrentTab(nextTab);
  deps.render();
  return true;
}

export function buildVerificationIntegrityAlert(
  code: string | null | undefined,
): HubAlertBanner | null {
  const normalized = code?.trim();
  if (!normalized) {
    return null;
  }
  switch (normalized) {
    case "WORKSPACE_AUTHORITY_INVALID":
      return {
        id: "workspace_integrity_alert",
        severity: "error",
        message: WORKSPACE_AUTHORITY_INVALID_ERROR_MESSAGE,
        actionLabel: "Open Settings",
        actionKind: "open_settings",
      };
    case "WKEK_COMMITMENT_INVALID":
      return {
        id: "workspace_integrity_alert",
        severity: "error",
        message: WKEK_COMMITMENT_INVALID_ERROR_MESSAGE,
        actionLabel: "Open Settings",
        actionKind: "open_settings",
      };
    case "SIGNED_AUTHORITY_REQUIRED":
      return {
        id: "workspace_integrity_alert",
        severity: "warning",
        message: SIGNED_AUTHORITY_REQUIRED_ERROR_MESSAGE,
        actionLabel: "Open Settings",
        actionKind: "open_settings",
      };
    case "PQ_HYBRID_KEM_REQUIRED":
      return {
        id: "workspace_integrity_alert",
        severity: "warning",
        message: PQ_HYBRID_KEM_REQUIRED_ERROR_MESSAGE,
        actionLabel: "Open Settings",
        actionKind: "open_settings",
      };
    case "IDENTITY_KEY_MISMATCH":
      return {
        id: "identity_verification_alert",
        severity: "error",
        message: IDENTITY_KEY_MISMATCH_ERROR_MESSAGE,
        actionLabel: "Review Devices",
        actionKind: "open_devices_settings",
      };
    case "DEVICE_ROSTER_UNVERIFIED":
      return {
        id: "identity_verification_alert",
        severity: "error",
        message: DEVICE_ROSTER_UNVERIFIED_ERROR_MESSAGE,
        actionLabel: "Review Devices",
        actionKind: "open_devices_settings",
      };
    case "DEVICE_ROSTER_ROLLBACK":
      return {
        id: "identity_verification_alert",
        severity: "error",
        message: DEVICE_ROSTER_ROLLBACK_ERROR_MESSAGE,
        actionLabel: "Review Devices",
        actionKind: "open_devices_settings",
      };
    case "DEVICE_ROSTER_EQUIVOCATION":
      return {
        id: "identity_verification_alert",
        severity: "error",
        message: DEVICE_ROSTER_EQUIVOCATION_ERROR_MESSAGE,
        actionLabel: "Review Devices",
        actionKind: "open_devices_settings",
      };
    case "BLOB_ROLLBACK_DETECTED":
      return {
        id: "workspace_integrity_alert",
        severity: "error",
        message: BLOB_ROLLBACK_DETECTED_ERROR_MESSAGE,
        actionLabel: "Open Settings",
        actionKind: "open_settings",
      };
    case "MANIFEST_ROLLBACK_DETECTED":
      return {
        id: "workspace_integrity_alert",
        severity: "error",
        message: MANIFEST_ROLLBACK_DETECTED_ERROR_MESSAGE,
        actionLabel: "Open Settings",
        actionKind: "open_settings",
      };
    default:
      return null;
  }
}
