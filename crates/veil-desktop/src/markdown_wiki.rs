//! Nextcloud Collectives-compatible Markdown Wiki backend (`#98`):
//! - In-memory hierarchical Collectives wiki tree indexing (`Readme.md` / `README.md` /
//!   `index.md` folder landing pages, breadcrumbs, relative `.md` and `[[wikilink]]` resolution).
//! - Pure-Rust, zero-dependency, fail-closed safe Markdown AST parser & YAML frontmatter
//!   extractor (zero raw HTML DOM nodes, zero external URLs or images, bounded nesting).
//! - Encrypted `+ New Page` and `+ New Subpage` creation (including atomic leaf-page promotion
//!   `Guide.md` -> `Guide/Readme.md` + `Guide/Subpage.md`) across all 4 `veil-storage` backends
//!   (`nextcloud`, `s3`, `onedrive`, `gdrive`) with strict `Editable` capability enforcement,
//!   optimistic concurrency, rollback safety, and deterministic zeroization.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Cursor;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::State;
use uuid::Uuid;
use veil_cli::envelope_codec::{
    manifest_resource_attr_key, wrap_dek_with_workspace_key_for_server, wrap_file_dek_for_server,
};
use veil_cli::{
    BlobFreshnessCommitmentInputDto, CapabilityAccessMode, CommitResourceBlobRequestDto,
    ERR_BLOB_ROLLBACK_DETECTED, EpochVerificationMode, ResourceCommitmentPinV2, SecretText,
    build_signed_blob_commitment, ephemeral_retrieve_verified, sha256_bytes,
    verify_commit_resource_blob_response, verify_create_resource_envelopes_response,
};
use veil_core::{ResourceId, WorkspaceId};
use veil_crypto::{
    CipherSuite, DEFAULT_CHUNK_SIZE, DocumentMetadata, MemoryLockPolicy, OpaqueBlobName,
    PayloadKey, PurgeRegistry, SealedBlob, SignedBlobFreshnessCommitment, WorkspaceManifest,
    generate_symmetric_key, scrub_stack_frame, seal_blob_stream,
};
use veil_storage::{BlobAddress, BlobId, BlobStream, StorageBackend, StorageError, WriteCondition};
use zeroize::{Zeroize, Zeroizing};

use crate::editor_io::{
    ScopedPurgeGuard, collect_target_device_pubkeys_with_guard, parse_optional_cipher_suite,
    rollback_uncommitted_blob, set_manifest_shares, unlock_manifest_with_mode,
    update_workspace_manifest_with_retry,
};
use crate::editor_runtime::{
    DEFAULT_MAX_EDITOR_DOCUMENT_BYTES, EditableDocumentContent, EditableDocumentFormat,
    EditorApplyEditRequest, EditorDraftSnapshot, EditorEditOperation, EditorRuntimeManager,
};
use crate::error::DesktopError;
use crate::state::{DesktopAppState, map_dpop_missing_to_vault_locked};
use crate::verification_adapter::{
    persist_resource_commitment_pin_blocking, read_verified_decrypted_manifest_snapshot_desktop,
    resolve_caller_commitment_signer_coords_desktop, verify_fetched_blob_commitment_desktop,
};
use crate::workspace_browser::{EffectivePermission, MAX_TREE_DEPTH, WorkspaceBrowserEntryDto};

// ---------------------------------------------------------------------------
// Hard DoS & Safety Bounds
// ---------------------------------------------------------------------------

/// Maximum UTF-8 frontmatter block size inspected at the top of a Markdown page.
pub const MAX_FRONTMATTER_BYTES: usize = 16 * 1024;
/// Maximum number of YAML frontmatter tags accepted per page.
pub const MAX_FRONTMATTER_TAGS: usize = 64;
/// Maximum character length of a frontmatter scalar (`title`, tag item).
pub const MAX_FRONTMATTER_FIELD_CHARS: usize = 256;
/// Maximum character length of a frontmatter `emoji` field.
pub const MAX_FRONTMATTER_EMOJI_CHARS: usize = 16;
/// Maximum recursive nesting depth for blockquotes, lists, and inline formatting.
pub const MAX_MARKDOWN_NESTING_DEPTH: usize = 16;
/// Maximum columns parsed in a single GFM pipe table.
pub const MAX_TABLE_COLUMNS: usize = 64;
/// Maximum body rows parsed in a single GFM pipe table.
pub const MAX_TABLE_ROWS: usize = 2_000;
/// Maximum cumulative cells parsed across all GFM pipe tables in a single document.
pub const MAX_TABLE_CELLS: usize = 20_000;
/// Maximum lines allowed in a single Markdown document before line splitting.
pub const MAX_MARKDOWN_LINES: usize = 50_000;
/// Maximum Table-of-Contents heading entries collected per Markdown document.
pub const MAX_TOC_HEADINGS: usize = 2_048;
/// Maximum items parsed in a single Markdown list block.
pub const MAX_LIST_ITEMS: usize = 4_096;
/// Maximum top-level / nested blocks emitted per Markdown document.
pub const MAX_MARKDOWN_BLOCKS: usize = 16_384;
/// Maximum total inline AST nodes emitted across a single Markdown document.
pub const MAX_MARKDOWN_INLINE_NODES: usize = 65_536;
/// Maximum byte length of a single wiki page filename segment.
pub const MAX_WIKI_SEGMENT_BYTES: usize = 200;
/// Maximum byte length inspected inside an angle-bracket autolink `<...>`.
const MAX_AUTOLINK_BYTES: usize = 2048;
/// Maximum byte length of a Markdown reference link label `[ref]`.
const MAX_REF_KEY_BYTES: usize = 512;
/// Maximum byte length of a single reference-link destination URL.
pub const MAX_REF_URL_BYTES: usize = 2_048;
/// Maximum cumulative bytes stored across all reference-link definitions in one document.
pub const MAX_TOTAL_REF_DEF_BYTES: usize = 128 * 1024;
/// Maximum cumulative bytes of resolved URLs emitted across inline link/image AST nodes.
pub const MAX_TOTAL_INLINE_URL_BYTES: usize = 1024 * 1024;
/// Maximum total folder + page nodes emitted by [`build_wiki_tree`].
pub const MAX_WIKI_TREE_NODES: usize = 25_000;
/// Maximum cumulative virtual path bytes accepted by [`build_wiki_tree`].
pub const MAX_WIKI_TREE_PATH_BYTES: usize = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Part A: Collectives Wiki Tree Indexer & Link Resolution
// ---------------------------------------------------------------------------

/// Lightweight reference to a Markdown wiki page in the decrypted workspace tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WikiPageRefDto {
    /// Humanized display title derived from folder/filename (updated in UI RAM once parsed).
    pub title: String,
    /// Canonical virtual path (e.g. `/Engineering/Readme.md`).
    pub virtual_path: String,
    /// Canonical parent folder path (`/` for root, `/Engineering` for `/Engineering/Readme.md`).
    pub folder_path: String,
    /// Opaque resource identifier from `WorkspaceManifest`, if indexed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    /// Opaque blob identifier on blind storage.
    pub opaque_blob_id: String,
    /// Whether this file acts as a Collectives folder landing page (`Readme.md`/`README.md`/`index.md`).
    pub is_folder_landing: bool,
    /// Rust-derived effective permission (`edit` or `view_only`).
    pub effective_permission: EffectivePermission,
}

/// Hierarchical Collectives wiki tree node (folder landing page, virtual folder section, or leaf page).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WikiPageNodeDto {
    /// Stable node key (`virtual_path` if backed by a page, otherwise `folder_path`).
    pub id: String,
    /// Display title derived from folder name or filename stem.
    pub title: String,
    /// Canonical folder path (`/` or `/Section/Sub`).
    pub folder_path: String,
    /// Backing Markdown virtual path if this node is a page or folder landing page; `None` for virtual folder sections without a `Readme.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_path: Option<String>,
    /// Opaque resource identifier if backed by a page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    /// Opaque blob identifier if backed by a page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opaque_blob_id: Option<String>,
    /// True if this node represents a folder landing page or virtual folder section.
    pub is_folder_landing: bool,
    /// Rust-derived effective permission if backed by a page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_permission: Option<EffectivePermission>,
    /// Current sync status if backed by a page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_status: Option<String>,
    /// Deterministically sorted child pages and nested folder sections.
    #[serde(default)]
    pub children: Vec<WikiPageNodeDto>,
}

/// Complete client-side Collectives wiki tree derived strictly in RAM from `WorkspaceManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceWikiTreeDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Decrypted workspace display name.
    pub display_name: String,
    /// Verified server-signed capability access mode (`editable` or `view_only`).
    pub access_mode: CapabilityAccessMode,
    /// Total count of Markdown pages (`.md` / `.markdown`) indexed in this workspace.
    pub total_pages: usize,
    /// Root landing page (`/Readme.md`, `/README.md`, or `/index.md`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_page: Option<WikiPageRefDto>,
    /// Top-level pages and nested folder sections.
    pub pages: Vec<WikiPageNodeDto>,
}

/// Clickable breadcrumb item for Collectives wiki navigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WikiBreadcrumbDto {
    /// Display label for this breadcrumb segment.
    pub label: String,
    /// Backing virtual path to open on click, if a landing page exists for this folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_path: Option<String>,
    /// Opaque resource identifier if backed by a page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    /// Whether this breadcrumb represents the currently active page.
    pub is_current: bool,
}

/// Result of resolving an internal relative `.md` link, `#anchor`, or `[[wikilink]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WikiLinkResolution {
    /// Same-page heading anchor (`#heading-slug`).
    Anchor {
        /// Normalized heading slug without leading `#`.
        slug: String,
    },
    /// Resolved to an existing encrypted Markdown page inside the workspace manifest.
    ResolvedPage {
        /// Canonical virtual path of the target page.
        virtual_path: String,
        /// Opaque resource identifier, if indexed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resource_id: Option<String>,
        /// Optional heading fragment slug.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fragment: Option<String>,
    },
    /// Valid internal Markdown target that does not yet exist in the workspace.
    UnresolvedPage {
        /// Suggested normalized virtual path for `+ Create Page` in Editable mode.
        suggested_virtual_path: String,
        /// Humanized suggested page title.
        suggested_title: String,
        /// Optional heading fragment slug.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fragment: Option<String>,
    },
    /// Rejected due to traversal, invalid characters, disallowed scheme, or non-Markdown target.
    Rejected {
        /// Non-secret reason for rejection.
        reason: String,
    },
}

/// Returns `true` if `virtual_path` has a valid `.md` or `.markdown` extension and passes
/// strict control-character and empty-stem checks matching `workspace_browser` and `editor_runtime`.
#[must_use]
pub fn is_markdown_virtual_path(virtual_path: &str) -> bool {
    if virtual_path.chars().any(char::is_control) || virtual_path.contains('\\') {
        return false;
    }
    let leaf = virtual_path
        .rsplit('/')
        .next()
        .unwrap_or(virtual_path)
        .trim();
    let Some((stem, ext)) = leaf.rsplit_once('.') else {
        return false;
    };
    if stem
        .trim_matches(|c: char| c == '.' || c.is_whitespace())
        .is_empty()
    {
        return false;
    }
    matches!(ext.to_ascii_lowercase().as_str(), "md" | "markdown")
}

/// Returns Collectives folder landing-page precedence (`0` = highest):
/// `Readme.md` (0) > `README.md` (1) > other case `readme.md`/`.markdown` (2) > `index.md`/`.markdown` (3).
#[must_use]
pub fn landing_page_priority(filename: &str) -> Option<u8> {
    let trimmed = filename.trim();
    if trimmed == "Readme.md" {
        return Some(0);
    }
    if trimmed == "README.md" {
        return Some(1);
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(lower.as_str(), "readme.md" | "readme.markdown") {
        return Some(2);
    }
    if matches!(lower.as_str(), "index.md" | "index.markdown") {
        return Some(3);
    }
    None
}

/// Strips `.md` or `.markdown` suffix (case-insensitive) from a filename leaf.
#[must_use]
pub fn strip_markdown_extension(filename: &str) -> &str {
    if let Some((stem, ext)) = filename.rsplit_once('.')
        && !stem.is_empty()
        && (ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown"))
    {
        stem
    } else {
        filename
    }
}

/// Derives a humanized Collectives display title from a canonical virtual path.
#[must_use]
pub fn derive_page_title_from_path(
    virtual_path: &str,
    is_folder_landing: bool,
    workspace_display_name: &str,
) -> String {
    let segments: Vec<&str> = virtual_path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if is_folder_landing {
        if segments.len() <= 1 {
            return workspace_display_name.to_owned();
        }
        return segments[segments.len() - 2].to_owned();
    }
    segments.last().map_or_else(
        || workspace_display_name.to_owned(),
        |leaf| strip_markdown_extension(leaf).to_owned(),
    )
}

fn cmp_wiki_name(a: &str, b: &str) -> std::cmp::Ordering {
    a.to_ascii_lowercase()
        .cmp(&b.to_ascii_lowercase())
        .then_with(|| a.cmp(b))
}

#[derive(Default)]
struct WikiFolderBuilder {
    landing_candidates: Vec<(u8, WorkspaceBrowserEntryDto)>,
    leaf_pages: Vec<WorkspaceBrowserEntryDto>,
    subfolders: BTreeMap<String, WikiFolderBuilder>,
}

impl WikiFolderBuilder {
    fn count_missing_folders(&self, folder_segments: &[String]) -> (usize, usize) {
        let mut cur = self;
        for (idx, seg) in folder_segments.iter().enumerate() {
            if let Some(child) = cur.subfolders.get(seg) {
                cur = child;
            } else {
                let remaining = &folder_segments[idx..];
                let bytes: usize = remaining.iter().map(|s| s.len().saturating_add(1)).sum();
                return (remaining.len(), bytes);
            }
        }
        (0, 0)
    }

    fn insert(&mut self, folder_segments: &[String], entry: WorkspaceBrowserEntryDto) {
        if let Some((first, rest)) = folder_segments.split_first() {
            self.subfolders
                .entry(first.clone())
                .or_default()
                .insert(rest, entry);
            return;
        }
        if let Some(priority) = landing_page_priority(&entry.name) {
            self.landing_candidates.push((priority, entry));
        } else {
            self.leaf_pages.push(entry);
        }
    }

    fn pick_landing(
        &mut self,
    ) -> (
        Option<WorkspaceBrowserEntryDto>,
        Vec<WorkspaceBrowserEntryDto>,
    ) {
        if self.landing_candidates.is_empty() {
            return (None, Vec::new());
        }
        self.landing_candidates.sort_by(|(pa, a), (pb, b)| {
            pa.cmp(pb)
                .then_with(|| cmp_wiki_name(&a.name, &b.name))
                .then_with(|| a.virtual_path.cmp(&b.virtual_path))
        });
        let mut iter = std::mem::take(&mut self.landing_candidates).into_iter();
        let primary = iter.next().map(|(_, e)| e);
        let extras: Vec<WorkspaceBrowserEntryDto> = iter.map(|(_, e)| e).collect();
        (primary, extras)
    }

    fn into_children(
        self,
        parent_folder_path: &str,
        workspace_display_name: &str,
    ) -> Vec<WikiPageNodeDto> {
        let mut folder_nodes = Vec::with_capacity(self.subfolders.len());
        for (segment, mut sub) in self.subfolders {
            let sub_folder_path = if parent_folder_path == "/" {
                format!("/{segment}")
            } else {
                format!("{parent_folder_path}/{segment}")
            };
            let (landing, extra_landings) = sub.pick_landing();
            sub.leaf_pages.extend(extra_landings);
            let children = sub.into_children(&sub_folder_path, workspace_display_name);

            if let Some(entry) = landing {
                let title =
                    derive_page_title_from_path(&entry.virtual_path, true, workspace_display_name);
                folder_nodes.push(WikiPageNodeDto {
                    id: entry.virtual_path.clone(),
                    title,
                    folder_path: sub_folder_path,
                    virtual_path: Some(entry.virtual_path),
                    resource_id: entry.resource_id,
                    opaque_blob_id: Some(entry.opaque_blob_id),
                    is_folder_landing: true,
                    effective_permission: Some(entry.effective_permission),
                    sync_status: Some(entry.sync_status),
                    children,
                });
            } else {
                folder_nodes.push(WikiPageNodeDto {
                    id: sub_folder_path.clone(),
                    title: segment,
                    folder_path: sub_folder_path,
                    virtual_path: None,
                    resource_id: None,
                    opaque_blob_id: None,
                    is_folder_landing: true,
                    effective_permission: None,
                    sync_status: None,
                    children,
                });
            }
        }
        folder_nodes
            .sort_by(|a, b| cmp_wiki_name(&a.title, &b.title).then_with(|| a.id.cmp(&b.id)));

        let mut leaf_nodes = Vec::with_capacity(self.leaf_pages.len());
        for entry in self.leaf_pages {
            let title =
                derive_page_title_from_path(&entry.virtual_path, false, workspace_display_name);
            leaf_nodes.push(WikiPageNodeDto {
                id: entry.virtual_path.clone(),
                title,
                folder_path: parent_folder_path.to_owned(),
                virtual_path: Some(entry.virtual_path),
                resource_id: entry.resource_id,
                opaque_blob_id: Some(entry.opaque_blob_id),
                is_folder_landing: false,
                effective_permission: Some(entry.effective_permission),
                sync_status: Some(entry.sync_status),
                children: Vec::new(),
            });
        }
        leaf_nodes.sort_by(|a, b| cmp_wiki_name(&a.title, &b.title).then_with(|| a.id.cmp(&b.id)));

        folder_nodes.extend(leaf_nodes);
        folder_nodes
    }
}

fn split_bounded_folder_segments(virtual_path: &str) -> Vec<String> {
    let parts: Vec<&str> = virtual_path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() <= 1 {
        return Vec::new();
    }
    let dirs = &parts[..parts.len() - 1];
    if dirs.len() <= MAX_TREE_DEPTH {
        dirs.iter().map(|s| (*s).to_owned()).collect()
    } else {
        let mut out: Vec<String> = dirs[..MAX_TREE_DEPTH - 1]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        out.push(dirs[MAX_TREE_DEPTH - 1..].join("/"));
        out
    }
}

/// Builds a deterministic Collectives-compatible in-memory wiki tree from decrypted
/// workspace entries, handling `Readme.md` / `README.md` / `index.md` folder landing pages,
/// virtual folder sections, dual-path coexistence (`/Section.md` and `/Section/Sub.md`),
/// `MAX_TREE_DEPTH` clamping, and aggregate node / path-byte `DoS` budgets
/// ([`MAX_WIKI_TREE_NODES`], [`MAX_WIKI_TREE_PATH_BYTES`]).
#[must_use]
pub fn build_wiki_tree(
    workspace_id: &str,
    display_name: &str,
    access_mode: CapabilityAccessMode,
    entries: &[WorkspaceBrowserEntryDto],
) -> WorkspaceWikiTreeDto {
    build_wiki_tree_with_limits(
        workspace_id,
        display_name,
        access_mode,
        entries,
        MAX_WIKI_TREE_NODES,
        MAX_WIKI_TREE_PATH_BYTES,
    )
}

fn build_wiki_tree_with_limits(
    workspace_id: &str,
    display_name: &str,
    access_mode: CapabilityAccessMode,
    entries: &[WorkspaceBrowserEntryDto],
    max_nodes: usize,
    max_path_bytes: usize,
) -> WorkspaceWikiTreeDto {
    let mut root = WikiFolderBuilder::default();
    let mut total_pages = 0usize;
    let mut allocated_nodes = 0usize;
    let mut allocated_path_bytes = 0usize;

    for entry in entries {
        if !is_markdown_virtual_path(&entry.virtual_path) {
            continue;
        }
        let folder_segments = split_bounded_folder_segments(&entry.virtual_path);
        let (new_folders, new_folder_bytes) = root.count_missing_folders(&folder_segments);
        let next_nodes = allocated_nodes
            .saturating_add(new_folders)
            .saturating_add(1);
        let next_path_bytes = allocated_path_bytes
            .saturating_add(new_folder_bytes)
            .saturating_add(entry.virtual_path.len());
        if next_nodes > max_nodes || next_path_bytes > max_path_bytes {
            continue;
        }
        allocated_nodes = next_nodes;
        allocated_path_bytes = next_path_bytes;
        total_pages += 1;
        root.insert(&folder_segments, entry.clone());
    }

    let (root_landing, extra_root_landings) = root.pick_landing();
    root.leaf_pages.extend(extra_root_landings);

    let root_page = root_landing.map(|entry| WikiPageRefDto {
        title: derive_page_title_from_path(&entry.virtual_path, true, display_name),
        virtual_path: entry.virtual_path,
        folder_path: "/".to_owned(),
        resource_id: entry.resource_id,
        opaque_blob_id: entry.opaque_blob_id,
        is_folder_landing: true,
        effective_permission: entry.effective_permission,
    });

    let pages = root.into_children("/", display_name);

    WorkspaceWikiTreeDto {
        workspace_id: workspace_id.to_owned(),
        display_name: display_name.to_owned(),
        access_mode,
        total_pages,
        root_page,
        pages,
    }
}

fn find_folder_node<'a>(
    nodes: &'a [WikiPageNodeDto],
    target_folder: &str,
) -> Option<&'a WikiPageNodeDto> {
    for node in nodes {
        if node.is_folder_landing && node.folder_path == target_folder {
            return Some(node);
        }
        if let Some(found) = find_folder_node(&node.children, target_folder) {
            return Some(found);
        }
    }
    None
}

fn find_page_node<'a>(
    nodes: &'a [WikiPageNodeDto],
    virtual_path: &str,
) -> Option<&'a WikiPageNodeDto> {
    for node in nodes {
        if node.virtual_path.as_deref() == Some(virtual_path) {
            return Some(node);
        }
        if let Some(found) = find_page_node(&node.children, virtual_path) {
            return Some(found);
        }
    }
    None
}

/// Computes clickable Collectives breadcrumbs from workspace root down to `active_virtual_path`.
#[must_use]
pub fn compute_wiki_breadcrumbs(
    tree: &WorkspaceWikiTreeDto,
    active_virtual_path: &str,
) -> Vec<WikiBreadcrumbDto> {
    let mut crumbs = Vec::new();
    let active_is_root_landing = tree
        .root_page
        .as_ref()
        .is_some_and(|rp| rp.virtual_path == active_virtual_path);

    crumbs.push(WikiBreadcrumbDto {
        label: tree.display_name.clone(),
        virtual_path: tree.root_page.as_ref().map(|r| r.virtual_path.clone()),
        resource_id: tree.root_page.as_ref().and_then(|r| r.resource_id.clone()),
        is_current: active_is_root_landing,
    });

    if active_is_root_landing {
        return crumbs;
    }

    let segments: Vec<&str> = active_virtual_path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return crumbs;
    }

    let leaf = segments[segments.len() - 1];
    let dir_segments = &segments[..segments.len() - 1];
    let is_active_landing = if dir_segments.is_empty() {
        false
    } else {
        let parent_folder = format!("/{}", dir_segments.join("/"));
        match find_folder_node(&tree.pages, &parent_folder) {
            Some(folder_node) => folder_node.virtual_path.as_deref() == Some(active_virtual_path),
            None => {
                if let Some(page_node) = find_page_node(&tree.pages, active_virtual_path) {
                    page_node.is_folder_landing
                } else {
                    landing_page_priority(leaf).is_some()
                }
            }
        }
    };

    let mut acc = String::new();
    for (idx, seg) in dir_segments.iter().enumerate() {
        acc.push('/');
        acc.push_str(seg);
        let is_last_dir = idx + 1 == dir_segments.len();
        let node = find_folder_node(&tree.pages, &acc);
        let is_current = is_last_dir && is_active_landing;
        let resource_id = if is_current {
            node.filter(|n| n.virtual_path.as_deref() == Some(active_virtual_path))
                .and_then(|n| n.resource_id.clone())
        } else {
            node.and_then(|n| n.resource_id.clone())
        };
        crumbs.push(WikiBreadcrumbDto {
            label: node.map_or_else(|| (*seg).to_owned(), |n| n.title.clone()),
            virtual_path: if is_current {
                Some(active_virtual_path.to_owned())
            } else {
                node.and_then(|n| n.virtual_path.clone())
            },
            resource_id,
            is_current,
        });
    }

    if !is_active_landing {
        let page_node = find_page_node(&tree.pages, active_virtual_path);
        crumbs.push(WikiBreadcrumbDto {
            label: page_node.map_or_else(
                || strip_markdown_extension(leaf).to_owned(),
                |n| n.title.clone(),
            ),
            virtual_path: Some(active_virtual_path.to_owned()),
            resource_id: page_node.and_then(|n| n.resource_id.clone()),
            is_current: true,
        });
    }

    crumbs
}

fn contains_encoded_traversal_or_separator(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") || lower.contains("%00")
}

fn percent_decode_once(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                let decoded = u8::try_from((h << 4) | l).ok()?;
                out.push(decoded);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn decode_percent_strict_bounded(raw: &str) -> Result<String, String> {
    if raw.contains('\\') || raw.chars().any(char::is_control) {
        return Err("path contains forbidden backslash or control characters".to_owned());
    }
    if contains_encoded_traversal_or_separator(raw) {
        return Err("path contains forbidden percent-encoded traversal or separator".to_owned());
    }
    let mut cur = raw.to_owned();
    let mut converged = false;
    for _ in 0..4 {
        let decoded = percent_decode_once(&cur)
            .ok_or_else(|| "path contains invalid UTF-8 percent-encoding".to_owned())?;
        if decoded.contains('\\')
            || decoded.chars().any(char::is_control)
            || contains_encoded_traversal_or_separator(&decoded)
        {
            return Err(
                "decoded path contains forbidden characters or encoded traversal".to_owned(),
            );
        }
        if decoded == cur {
            converged = true;
            break;
        }
        cur = decoded;
    }
    if !converged {
        let next = percent_decode_once(&cur)
            .ok_or_else(|| "path contains invalid UTF-8 percent-encoding".to_owned())?;
        if next != cur || contains_encoded_traversal_or_separator(&next) {
            return Err("path contains excessive nested percent-encoding".to_owned());
        }
    }
    Ok(cur)
}

fn resolve_relative_segments(
    base_dir_segments: &[&str],
    rel_path: &str,
) -> Result<Vec<String>, String> {
    let decoded = decode_percent_strict_bounded(rel_path)?;
    if decoded.starts_with("//") {
        return Err("protocol-relative authority paths are forbidden".to_owned());
    }
    if has_url_scheme(&decoded) {
        return Err("external or scheme-prefixed URLs are forbidden".to_owned());
    }

    let mut stack: Vec<String> = if decoded.starts_with('/') {
        Vec::new()
    } else {
        base_dir_segments.iter().map(|s| (*s).to_owned()).collect()
    };

    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.pop().is_none() {
                return Err("path traversal above workspace root is forbidden".to_owned());
            }
            continue;
        }
        if seg.contains(':') {
            return Err("colon/drive-letter segments are forbidden".to_owned());
        }
        stack.push(seg.to_owned());
    }

    if stack.len() > MAX_TREE_DEPTH + 1 {
        return Err(format!(
            "resolved wiki path exceeds maximum depth of {MAX_TREE_DEPTH}"
        ));
    }

    Ok(stack)
}

fn find_folder_landing_entry<'a>(
    entries: &'a [WorkspaceBrowserEntryDto],
    folder_path: &str,
) -> Option<&'a WorkspaceBrowserEntryDto> {
    let mut best: Option<(u8, &'a WorkspaceBrowserEntryDto)> = None;
    for entry in entries {
        if !is_markdown_virtual_path(&entry.virtual_path) {
            continue;
        }
        let parent = entry
            .virtual_path
            .rsplit_once('/')
            .map_or("/", |(dir, _)| if dir.is_empty() { "/" } else { dir });
        if !parent.eq_ignore_ascii_case(folder_path) {
            continue;
        }
        let leaf = entry
            .virtual_path
            .rsplit('/')
            .next()
            .unwrap_or(&entry.virtual_path);
        if let Some(prio) = landing_page_priority(leaf) {
            let replace = match best {
                None => true,
                Some((best_prio, best_entry)) => {
                    prio < best_prio
                        || (prio == best_prio && entry.virtual_path < best_entry.virtual_path)
                }
            };
            if replace {
                best = Some((prio, entry));
            }
        }
    }
    best.map(|(_, e)| e)
}

/// Resolves a relative `.md`/`.markdown` path, same-document `#anchor`, or `[[wikilink]]`
/// against decrypted workspace entries, failing closed on path traversal, backslashes,
/// percent-encoded traversal, external schemes, and non-Markdown targets.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn resolve_wiki_link(
    entries: &[WorkspaceBrowserEntryDto],
    current_virtual_path: &str,
    raw_target: &str,
) -> WikiLinkResolution {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return WikiLinkResolution::Rejected {
            reason: "empty link target".to_owned(),
        };
    }
    if trimmed.chars().any(char::is_control) {
        return WikiLinkResolution::Rejected {
            reason: "link target contains control characters".to_owned(),
        };
    }

    // Handle `[[...]]` wrapper if caller passes raw wikilink syntax.
    let (is_wikilink, inner) = if let Some(stripped) = trimmed
        .strip_prefix("[[")
        .and_then(|s| s.strip_suffix("]]"))
    {
        let target_only = stripped.split('|').next().unwrap_or("").trim();
        (true, target_only)
    } else {
        (false, trimmed)
    };

    if inner.is_empty() {
        return WikiLinkResolution::Rejected {
            reason: "empty link target".to_owned(),
        };
    }

    if let Some(raw_anchor) = inner.strip_prefix('#') {
        let mut seen = BTreeMap::new();
        let slug = slugify_heading(raw_anchor, &mut seen);
        return WikiLinkResolution::Anchor { slug };
    }

    let (path_part, fragment) = match inner.split_once('#') {
        Some((p, frag)) => {
            let mut seen = BTreeMap::new();
            let slug = if frag.trim().is_empty() {
                None
            } else {
                Some(slugify_heading(frag, &mut seen))
            };
            (p.trim(), slug)
        }
        None => (inner, None),
    };

    if path_part.is_empty() {
        return match fragment {
            Some(slug) => WikiLinkResolution::Anchor { slug },
            None => WikiLinkResolution::Rejected {
                reason: "empty link path".to_owned(),
            },
        };
    }

    let base_segments: Vec<&str> = {
        let parts: Vec<&str> = current_virtual_path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        if parts.len() <= 1 {
            Vec::new()
        } else {
            parts[..parts.len() - 1].to_vec()
        }
    };

    let resolved_segments = match resolve_relative_segments(&base_segments, path_part) {
        Ok(segs) => segs,
        Err(reason) => return WikiLinkResolution::Rejected { reason },
    };

    if resolved_segments.is_empty() {
        if let Some(root_landing) = find_folder_landing_entry(entries, "/") {
            return WikiLinkResolution::ResolvedPage {
                virtual_path: root_landing.virtual_path.clone(),
                resource_id: root_landing.resource_id.clone(),
                fragment,
            };
        }
        return WikiLinkResolution::UnresolvedPage {
            suggested_virtual_path: "/Readme.md".to_owned(),
            suggested_title: "Readme".to_owned(),
            fragment,
        };
    }

    if resolved_segments
        .iter()
        .any(|seg| seg.trim().starts_with('.'))
    {
        return WikiLinkResolution::Rejected {
            reason: "dotfile or leading-dot wiki path segments are forbidden".to_owned(),
        };
    }

    let candidate_path = format!("/{}", resolved_segments.join("/"));
    let md_entries: Vec<&WorkspaceBrowserEntryDto> = entries
        .iter()
        .filter(|e| is_markdown_virtual_path(&e.virtual_path))
        .collect();

    // 1. Exact or case-insensitive direct match (if target already has .md/.markdown).
    if is_markdown_virtual_path(&candidate_path) {
        if let Some(hit) = md_entries
            .iter()
            .find(|e| e.virtual_path == candidate_path)
            .or_else(|| {
                md_entries
                    .iter()
                    .find(|e| e.virtual_path.eq_ignore_ascii_case(&candidate_path))
            })
        {
            return WikiLinkResolution::ResolvedPage {
                virtual_path: hit.virtual_path.clone(),
                resource_id: hit.resource_id.clone(),
                fragment,
            };
        }
        let leaf = resolved_segments.last().map_or_else(
            || "Untitled".to_owned(),
            |s| strip_markdown_extension(s).to_owned(),
        );
        return WikiLinkResolution::UnresolvedPage {
            suggested_virtual_path: candidate_path,
            suggested_title: leaf,
            fragment,
        };
    }

    // Reject explicit non-markdown extensions (e.g., `./secret.pdf`, `../notes.txt`, `evil.html`)
    // when not a folder reference.
    if let Some(last) = resolved_segments.last()
        && let Some((stem, ext)) = last.rsplit_once('.')
        && !stem.is_empty()
        && !ext.is_empty()
        && !matches!(ext.to_ascii_lowercase().as_str(), "md" | "markdown")
    {
        return WikiLinkResolution::Rejected {
            reason: format!("link target `.{ext}` is not a Markdown wiki page"),
        };
    }

    // 2. Folder landing page match (e.g., `./SubFolder/` or `[[Engineering]]`).
    if let Some(landing) = find_folder_landing_entry(entries, &candidate_path) {
        return WikiLinkResolution::ResolvedPage {
            virtual_path: landing.virtual_path.clone(),
            resource_id: landing.resource_id.clone(),
            fragment,
        };
    }

    // 3. Relative path + `.md` or `.markdown`.
    for ext in [".md", ".markdown"] {
        let with_ext = format!("{candidate_path}{ext}");
        if let Some(hit) = md_entries
            .iter()
            .find(|e| e.virtual_path.eq_ignore_ascii_case(&with_ext))
        {
            return WikiLinkResolution::ResolvedPage {
                virtual_path: hit.virtual_path.clone(),
                resource_id: hit.resource_id.clone(),
                fragment,
            };
        }
    }

    // 4. For wikilinks (e.g., `[[Runbook]]` or `[[Engineering/Runbook]]`), also search workspace-root
    //    and unique stem/folder matches across the entire workspace deterministically.
    if is_wikilink {
        if let Ok(root_segs) = resolve_relative_segments(&[], path_part)
            && !root_segs.is_empty()
        {
            let root_candidate = format!("/{}", root_segs.join("/"));
            if let Some(landing) = find_folder_landing_entry(entries, &root_candidate) {
                return WikiLinkResolution::ResolvedPage {
                    virtual_path: landing.virtual_path.clone(),
                    resource_id: landing.resource_id.clone(),
                    fragment,
                };
            }
            for ext in [".md", ".markdown"] {
                let with_ext = format!("{root_candidate}{ext}");
                if let Some(hit) = md_entries
                    .iter()
                    .find(|e| e.virtual_path.eq_ignore_ascii_case(&with_ext))
                {
                    return WikiLinkResolution::ResolvedPage {
                        virtual_path: hit.virtual_path.clone(),
                        resource_id: hit.resource_id.clone(),
                        fragment,
                    };
                }
            }
        }

        // Stem or folder-name match across all workspace pages (deterministic tie-break: shortest path, then lexicographical).
        let needle = path_part.trim_matches('/');
        if !needle.contains('/') {
            let mut matches: Vec<&WorkspaceBrowserEntryDto> = md_entries
                .iter()
                .copied()
                .filter(|e| {
                    let leaf = e.virtual_path.rsplit('/').next().unwrap_or(&e.virtual_path);
                    let stem = strip_markdown_extension(leaf);
                    if stem.eq_ignore_ascii_case(needle) {
                        return true;
                    }
                    if landing_page_priority(leaf).is_some() {
                        let parent_name = e
                            .virtual_path
                            .trim_matches('/')
                            .split('/')
                            .rev()
                            .nth(1)
                            .unwrap_or("");
                        return parent_name.eq_ignore_ascii_case(needle);
                    }
                    false
                })
                .collect();
            matches.sort_by(|a, b| {
                a.virtual_path
                    .len()
                    .cmp(&b.virtual_path.len())
                    .then_with(|| a.virtual_path.cmp(&b.virtual_path))
            });
            if let Some(hit) = matches.first() {
                return WikiLinkResolution::ResolvedPage {
                    virtual_path: hit.virtual_path.clone(),
                    resource_id: hit.resource_id.clone(),
                    fragment,
                };
            }
        }
    }

    let suggested_title = resolved_segments
        .last()
        .cloned()
        .unwrap_or_else(|| "Untitled".to_owned());
    let suggested_virtual_path = format!("{candidate_path}.md");
    if !is_markdown_virtual_path(&suggested_virtual_path) {
        return WikiLinkResolution::Rejected {
            reason: "resolved link target is not a valid Markdown filename".to_owned(),
        };
    }

    WikiLinkResolution::UnresolvedPage {
        suggested_virtual_path,
        suggested_title,
        fragment,
    }
}

/// Validates and normalizes a workspace-relative Markdown virtual path for page creation.
pub fn validate_and_normalize_wiki_path(raw_path: &str) -> Result<String, DesktopError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(DesktopError::InvalidInput(
            "wiki page virtual path cannot be empty".to_owned(),
        ));
    }
    let decoded = decode_percent_strict_bounded(trimmed).map_err(DesktopError::InvalidInput)?;
    if decoded.split('/').any(|seg| {
        let s = seg.trim();
        s == "." || s == ".." || s.starts_with('.') || s.contains(':')
    }) {
        return Err(DesktopError::InvalidInput(
            "wiki page virtual path cannot contain traversal, leading-dot, or colon segments"
                .to_owned(),
        ));
    }
    if !trimmed.starts_with('/') {
        return Err(DesktopError::InvalidInput(
            "wiki page virtual path must start with `/`".to_owned(),
        ));
    }
    if trimmed.ends_with('/') {
        return Err(DesktopError::InvalidInput(
            "wiki page virtual path must refer to a Markdown file, not a directory".to_owned(),
        ));
    }

    let segments: Vec<&str> = trimmed[1..].split('/').collect();
    if segments.is_empty() || segments.len() > MAX_TREE_DEPTH + 1 {
        return Err(DesktopError::InvalidInput(format!(
            "wiki page path depth must be between 1 and {}",
            MAX_TREE_DEPTH + 1
        )));
    }

    let mut normalized = String::new();
    for seg in &segments {
        let s = seg.trim();
        if s.is_empty()
            || s == "."
            || s == ".."
            || s.starts_with('.')
            || s.len() > MAX_WIKI_SEGMENT_BYTES
            || s.contains(':')
            || s.chars().any(char::is_control)
        {
            return Err(DesktopError::InvalidInput(format!(
                "invalid wiki path segment `{seg}`"
            )));
        }
        normalized.push('/');
        normalized.push_str(s);
    }

    if !is_markdown_virtual_path(&normalized) {
        return Err(DesktopError::InvalidInput(
            "wiki page path must have a valid `.md` or `.markdown` filename".to_owned(),
        ));
    }

    Ok(normalized)
}

/// Validates a user-supplied page/subpage title or filename segment and ensures a `.md`/`.markdown`
/// extension, rejecting path separators, traversal segments, control chars, and empty stems.
pub fn sanitize_subpage_segment(raw_title_or_filename: &str) -> Result<String, DesktopError> {
    let trimmed = raw_title_or_filename.trim();
    if trimmed.is_empty() {
        return Err(DesktopError::InvalidInput(
            "wiki page title cannot be empty".to_owned(),
        ));
    }
    let decoded = decode_percent_strict_bounded(trimmed).map_err(DesktopError::InvalidInput)?;
    if trimmed.contains('/')
        || trimmed.contains(':')
        || decoded.contains('/')
        || decoded.contains(':')
        || decoded.trim() == "."
        || decoded.trim() == ".."
        || decoded.trim().starts_with('.')
    {
        return Err(DesktopError::InvalidInput(
            "wiki page title cannot contain path separators, colons, leading dots, or control characters"
                .to_owned(),
        ));
    }
    if trimmed == "." || trimmed == ".." || trimmed.starts_with('.') {
        return Err(DesktopError::InvalidInput(
            "wiki page title cannot be a dotfile or start with `.`".to_owned(),
        ));
    }
    let with_ext = if is_markdown_virtual_path(&format!("/{trimmed}")) {
        trimmed.to_owned()
    } else {
        let stem = trimmed.trim_matches(|c: char| c == '.' || c.is_whitespace());
        if stem.is_empty() {
            return Err(DesktopError::InvalidInput(
                "wiki page title must contain at least one non-dot character".to_owned(),
            ));
        }
        format!("{trimmed}.md")
    };
    if with_ext.len() > MAX_WIKI_SEGMENT_BYTES {
        return Err(DesktopError::InvalidInput(format!(
            "wiki page filename exceeds maximum length of {MAX_WIKI_SEGMENT_BYTES} bytes"
        )));
    }
    if !is_markdown_virtual_path(&format!("/{with_ext}")) {
        return Err(DesktopError::InvalidInput(
            "wiki page filename is not a valid Markdown filename".to_owned(),
        ));
    }
    Ok(with_ext)
}

// ---------------------------------------------------------------------------
// Part B: Pure-Rust Zero-Dep Safe Markdown Parser & Frontmatter Extractor
// ---------------------------------------------------------------------------

/// GFM callout alert kind (`> [!NOTE]`, `> [!TIP]`, `> [!IMPORTANT]`, `> [!WARNING]`, `> [!CAUTION]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalloutKind {
    Note,
    Tip,
    Important,
    Warning,
    Caution,
}

/// GFM pipe table column alignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TableAlignment {
    None,
    Left,
    Center,
    Right,
}

/// Non-secret reason a URL or image was neutralized by the zero-knowledge Markdown policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockedUrlReason {
    DangerousScheme,
    ExternalNetwork,
    ExternalMediaPolicy,
    InvalidPath,
}

/// Safe YAML frontmatter extracted from the top of a Markdown page.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkdownFrontmatterDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emoji: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl Zeroize for MarkdownFrontmatterDto {
    fn zeroize(&mut self) {
        if let Some(ref mut t) = self.title {
            t.zeroize();
        }
        if let Some(ref mut e) = self.emoji {
            e.zeroize();
        }
        for tag in &mut self.tags {
            tag.zeroize();
        }
        self.tags.clear();
    }
}

impl Drop for MarkdownFrontmatterDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for MarkdownFrontmatterDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MarkdownFrontmatterDto")
            .field("has_title", &self.title.is_some())
            .field("has_emoji", &self.emoji.is_some())
            .field("tag_count", &self.tags.len())
            .finish()
    }
}

/// Single Table of Contents entry (`H1`–`H4`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WikiTocEntryDto {
    pub level: u8,
    pub slug: String,
    pub text: String,
    pub source_line: usize,
}

impl Zeroize for WikiTocEntryDto {
    fn zeroize(&mut self) {
        self.slug.zeroize();
        self.text.zeroize();
    }
}

impl Drop for WikiTocEntryDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for WikiTocEntryDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WikiTocEntryDto")
            .field("level", &self.level)
            .field("slug", &"[REDACTED]")
            .field("source_line", &self.source_line)
            .field("text", &"[REDACTED]")
            .finish()
    }
}

/// Safe inline Markdown AST node (zero raw HTML nodes).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MarkdownInlineDto {
    /// Literal text (all raw HTML tags are strictly emitted as `Text`).
    Text { text: String },
    /// Bold emphasis (`**...**` / `__...__`).
    Strong { children: Vec<MarkdownInlineDto> },
    /// Italic emphasis (`*...*` / `_..._`).
    Emphasis { children: Vec<MarkdownInlineDto> },
    /// Strikethrough (`~~...~~`).
    Strikethrough { children: Vec<MarkdownInlineDto> },
    /// Inline code span (`` `...` ``).
    Code { code: String },
    /// Internal relative `.md` link, `#anchor`, or `[[wikilink]]`.
    InternalLink {
        label: Vec<MarkdownInlineDto>,
        target: String,
        is_wikilink: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fragment: Option<String>,
    },
    /// Blocked external or dangerous-scheme URL (rendered strictly as non-navigable badge).
    BlockedExternalLink {
        label: String,
        display_target: String,
        reason: BlockedUrlReason,
    },
    /// Blocked image (zero network fetches, zero `<img>` DOM nodes).
    BlockedImage {
        alt: String,
        display_src: String,
        reason: BlockedUrlReason,
    },
    /// Explicit line break.
    LineBreak,
}

impl Zeroize for MarkdownInlineDto {
    fn zeroize(&mut self) {
        match self {
            Self::Text { text } => text.zeroize(),
            Self::Strong { children }
            | Self::Emphasis { children }
            | Self::Strikethrough { children } => {
                for c in children.iter_mut() {
                    c.zeroize();
                }
                children.clear();
            }
            Self::Code { code } => code.zeroize(),
            Self::InternalLink {
                label,
                target,
                fragment,
                ..
            } => {
                for c in label.iter_mut() {
                    c.zeroize();
                }
                label.clear();
                target.zeroize();
                if let Some(f) = fragment {
                    f.zeroize();
                }
            }
            Self::BlockedExternalLink {
                label,
                display_target,
                ..
            } => {
                label.zeroize();
                display_target.zeroize();
            }
            Self::BlockedImage {
                alt, display_src, ..
            } => {
                alt.zeroize();
                display_src.zeroize();
            }
            Self::LineBreak => {}
        }
    }
}

impl Drop for MarkdownInlineDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for MarkdownInlineDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text { text } => f
                .debug_struct("Text")
                .field("len", &text.len())
                .field("text", &"[REDACTED]")
                .finish(),
            Self::Strong { children } => f
                .debug_struct("Strong")
                .field("children", &children.len())
                .finish(),
            Self::Emphasis { children } => f
                .debug_struct("Emphasis")
                .field("children", &children.len())
                .finish(),
            Self::Strikethrough { children } => f
                .debug_struct("Strikethrough")
                .field("children", &children.len())
                .finish(),
            Self::Code { code } => f
                .debug_struct("Code")
                .field("len", &code.len())
                .field("code", &"[REDACTED]")
                .finish(),
            Self::InternalLink { is_wikilink, .. } => f
                .debug_struct("InternalLink")
                .field("is_wikilink", is_wikilink)
                .field("target", &"[REDACTED]")
                .finish(),
            Self::BlockedExternalLink { reason, .. } => f
                .debug_struct("BlockedExternalLink")
                .field("reason", reason)
                .finish(),
            Self::BlockedImage { reason, .. } => f
                .debug_struct("BlockedImage")
                .field("reason", reason)
                .finish(),
            Self::LineBreak => f.write_str("LineBreak"),
        }
    }
}

/// List item (normal bullet/ordered item or interactive task checklist with exact 0-based `source_line`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkdownListItemDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<bool>,
    pub source_line: usize,
    pub blocks: Vec<MarkdownBlockDto>,
}

impl Zeroize for MarkdownListItemDto {
    fn zeroize(&mut self) {
        for b in &mut self.blocks {
            b.zeroize();
        }
        self.blocks.clear();
    }
}

impl Drop for MarkdownListItemDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for MarkdownListItemDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MarkdownListItemDto")
            .field("checked", &self.checked)
            .field("source_line", &self.source_line)
            .field("blocks", &self.blocks.len())
            .finish()
    }
}

/// Safe block-level Markdown AST node (zero raw HTML nodes).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MarkdownBlockDto {
    Heading {
        level: u8,
        slug: String,
        inlines: Vec<MarkdownInlineDto>,
        plain_text: String,
        source_line: usize,
    },
    Paragraph {
        inlines: Vec<MarkdownInlineDto>,
        source_line: usize,
    },
    CodeBlock {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        language: Option<String>,
        code: String,
        source_line: usize,
    },
    Blockquote {
        blocks: Vec<MarkdownBlockDto>,
        source_line: usize,
    },
    Callout {
        kind: CalloutKind,
        blocks: Vec<MarkdownBlockDto>,
        source_line: usize,
    },
    List {
        ordered: bool,
        start: u32,
        items: Vec<MarkdownListItemDto>,
        source_line: usize,
    },
    Table {
        headers: Vec<Vec<MarkdownInlineDto>>,
        alignments: Vec<TableAlignment>,
        rows: Vec<Vec<Vec<MarkdownInlineDto>>>,
        source_line: usize,
    },
    HorizontalRule {
        source_line: usize,
    },
}

impl Zeroize for MarkdownBlockDto {
    fn zeroize(&mut self) {
        match self {
            Self::Heading {
                slug,
                inlines,
                plain_text,
                ..
            } => {
                slug.zeroize();
                plain_text.zeroize();
                for i in inlines.iter_mut() {
                    i.zeroize();
                }
                inlines.clear();
            }
            Self::Paragraph { inlines, .. } => {
                for i in inlines.iter_mut() {
                    i.zeroize();
                }
                inlines.clear();
            }
            Self::CodeBlock { language, code, .. } => {
                if let Some(l) = language {
                    l.zeroize();
                }
                code.zeroize();
            }
            Self::Blockquote { blocks, .. } | Self::Callout { blocks, .. } => {
                for b in blocks.iter_mut() {
                    b.zeroize();
                }
                blocks.clear();
            }
            Self::List { items, .. } => {
                for item in items.iter_mut() {
                    item.zeroize();
                }
                items.clear();
            }
            Self::Table { headers, rows, .. } => {
                for cell in headers.iter_mut() {
                    for i in cell.iter_mut() {
                        i.zeroize();
                    }
                    cell.clear();
                }
                headers.clear();
                for row in rows.iter_mut() {
                    for cell in row.iter_mut() {
                        for i in cell.iter_mut() {
                            i.zeroize();
                        }
                        cell.clear();
                    }
                    row.clear();
                }
                rows.clear();
            }
            Self::HorizontalRule { .. } => {}
        }
    }
}

impl Drop for MarkdownBlockDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for MarkdownBlockDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Heading {
                level, source_line, ..
            } => f
                .debug_struct("Heading")
                .field("level", level)
                .field("source_line", source_line)
                .field("text", &"[REDACTED]")
                .finish(),
            Self::Paragraph {
                inlines,
                source_line,
            } => f
                .debug_struct("Paragraph")
                .field("inlines", &inlines.len())
                .field("source_line", source_line)
                .finish(),
            Self::CodeBlock {
                language,
                code,
                source_line,
            } => f
                .debug_struct("CodeBlock")
                .field("language", language)
                .field("bytes", &code.len())
                .field("source_line", source_line)
                .finish(),
            Self::Blockquote {
                blocks,
                source_line,
            } => f
                .debug_struct("Blockquote")
                .field("blocks", &blocks.len())
                .field("source_line", source_line)
                .finish(),
            Self::Callout {
                kind,
                blocks,
                source_line,
            } => f
                .debug_struct("Callout")
                .field("kind", kind)
                .field("blocks", &blocks.len())
                .field("source_line", source_line)
                .finish(),
            Self::List {
                ordered,
                items,
                source_line,
                ..
            } => f
                .debug_struct("List")
                .field("ordered", ordered)
                .field("items", &items.len())
                .field("source_line", source_line)
                .finish(),
            Self::Table {
                headers,
                rows,
                source_line,
                ..
            } => f
                .debug_struct("Table")
                .field("cols", &headers.len())
                .field("rows", &rows.len())
                .field("source_line", source_line)
                .finish(),
            Self::HorizontalRule { source_line } => f
                .debug_struct("HorizontalRule")
                .field("source_line", source_line)
                .finish(),
        }
    }
}

/// Complete parsed zero-XSS Markdown document returned by `parse_markdown_document` and
/// `wiki_parse_active_document`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedMarkdownDocumentDto {
    /// Resolved display title (frontmatter `title` -> first `# Heading` -> path fallback).
    pub display_title: String,
    /// Optional safe YAML frontmatter (`title`, `emoji`, `tags`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontmatter: Option<MarkdownFrontmatterDto>,
    /// Live Table of Contents entries (`H1`–`H4`).
    pub toc: Vec<WikiTocEntryDto>,
    /// Safe block AST (zero raw HTML DOM nodes).
    pub blocks: Vec<MarkdownBlockDto>,
    /// Number of external/dangerous links or images neutralized by policy.
    pub blocked_external_count: usize,
}

impl Zeroize for ParsedMarkdownDocumentDto {
    fn zeroize(&mut self) {
        self.display_title.zeroize();
        if let Some(ref mut fm) = self.frontmatter {
            fm.zeroize();
        }
        for entry in &mut self.toc {
            entry.zeroize();
        }
        self.toc.clear();
        for block in &mut self.blocks {
            block.zeroize();
        }
        self.blocks.clear();
    }
}

impl Drop for ParsedMarkdownDocumentDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for ParsedMarkdownDocumentDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedMarkdownDocumentDto")
            .field("display_title", &"[REDACTED]")
            .field("frontmatter", &self.frontmatter)
            .field("toc_entries", &self.toc.len())
            .field("blocks", &self.blocks.len())
            .field("blocked_external_count", &self.blocked_external_count)
            .finish()
    }
}

/// Deterministic GitHub/Collectives heading anchor slugger with per-document deduplication.
pub fn slugify_heading(text: &str, seen: &mut BTreeMap<String, usize>) -> String {
    let mut base = String::new();
    let mut prev_dash = false;
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                base.push(lower);
            }
            prev_dash = false;
        } else if (ch.is_whitespace() || ch == '-' || ch == '_') && !base.is_empty() && !prev_dash {
            base.push('-');
            prev_dash = true;
        }
    }
    while base.ends_with('-') {
        base.pop();
    }
    if base.is_empty() {
        base.push_str("section");
    }

    let count = seen.entry(base.clone()).or_insert(0);
    let slug = if *count == 0 {
        base
    } else {
        format!("{base}-{}", *count)
    };
    *count += 1;
    slug
}

fn sanitize_frontmatter_scalar(raw: &str, max_chars: usize) -> Option<String> {
    let mut s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s = &s[1..s.len() - 1];
    }
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Extracts bounded safe YAML frontmatter (`title`, `emoji`, `tags`) from the start of `raw`,
/// returning `(frontmatter, body_slice, body_start_line_0_based)`.
#[must_use]
pub fn extract_frontmatter_and_body(raw: &str) -> (Option<MarkdownFrontmatterDto>, &str, usize) {
    let first_line_end = raw.find('\n').unwrap_or(raw.len());
    let first_line = raw[..first_line_end].trim_end_matches('\r');
    if first_line != "---" || first_line_end == raw.len() {
        return (None, raw, 0);
    }

    let mut offset = first_line_end + 1;
    let mut line_idx = 1usize;
    let mut closing_end: Option<(usize, usize)> = None;
    let mut fm_lines: Vec<&str> = Vec::new();

    while offset <= raw.len() && offset <= MAX_FRONTMATTER_BYTES {
        let rest = &raw[offset..];
        let rel_end = rest.find('\n').unwrap_or(rest.len());
        let line = rest[..rel_end].trim_end_matches('\r');
        let next_offset = if rel_end < rest.len() {
            offset + rel_end + 1
        } else {
            raw.len()
        };
        if line == "---" || line == "..." {
            closing_end = Some((next_offset, line_idx + 1));
            break;
        }
        fm_lines.push(line);
        line_idx += 1;
        if next_offset == raw.len() {
            break;
        }
        offset = next_offset;
    }

    let Some((body_offset, body_start_line)) = closing_end else {
        return (None, raw, 0);
    };

    let mut title: Option<String> = None;
    let mut emoji: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut in_tags_list = false;

    for line in fm_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if in_tags_list {
            if let Some(item) = trimmed.strip_prefix("- ") {
                if tags.len() < MAX_FRONTMATTER_TAGS
                    && let Some(clean) =
                        sanitize_frontmatter_scalar(item, MAX_FRONTMATTER_FIELD_CHARS)
                {
                    tags.push(clean);
                }
                continue;
            }
            in_tags_list = false;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once(':') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        match key.as_str() {
            "title" => {
                title = sanitize_frontmatter_scalar(val, MAX_FRONTMATTER_FIELD_CHARS);
            }
            "emoji" | "icon" => {
                emoji = sanitize_frontmatter_scalar(val, MAX_FRONTMATTER_EMOJI_CHARS);
            }
            "tags" => {
                if val.is_empty() {
                    in_tags_list = true;
                } else if let Some(inner) = val.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
                {
                    for part in inner.split(',') {
                        if tags.len() >= MAX_FRONTMATTER_TAGS {
                            break;
                        }
                        if let Some(clean) =
                            sanitize_frontmatter_scalar(part, MAX_FRONTMATTER_FIELD_CHARS)
                        {
                            tags.push(clean);
                        }
                    }
                } else if let Some(single) =
                    sanitize_frontmatter_scalar(val, MAX_FRONTMATTER_FIELD_CHARS)
                    && tags.len() < MAX_FRONTMATTER_TAGS
                {
                    tags.push(single);
                }
            }
            _ => {}
        }
    }

    let fm = if title.is_some() || emoji.is_some() || !tags.is_empty() {
        Some(MarkdownFrontmatterDto { title, emoji, tags })
    } else {
        None
    };

    (fm, &raw[body_offset..], body_start_line)
}

fn decode_basic_html_entities_for_url_check(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'#' {
                // HTML5 numeric character reference: supports arbitrary leading zeros and
                // optional trailing `;` (e.g., `&#00000000000058;`, `&#58alert(1)`, `&#x00003a`).
                let is_hex = i + 2 < bytes.len() && matches!(bytes[i + 2], b'x' | b'X');
                let digits_start = if is_hex { i + 3 } else { i + 2 };
                let mut digits_end = digits_start;
                while digits_end < bytes.len() {
                    let b = bytes[digits_end];
                    let ok = if is_hex {
                        b.is_ascii_hexdigit()
                    } else {
                        b.is_ascii_digit()
                    };
                    if ok {
                        digits_end += 1;
                    } else {
                        break;
                    }
                }
                if digits_end > digits_start {
                    let raw_digits = &input[digits_start..digits_end];
                    let trimmed_zeros = raw_digits.trim_start_matches('0');
                    let normalized_digits = if trimmed_zeros.is_empty() {
                        "0"
                    } else {
                        trimmed_zeros
                    };
                    let decoded_char = if is_hex {
                        if normalized_digits.len() <= 6 {
                            u32::from_str_radix(normalized_digits, 16)
                                .ok()
                                .and_then(char::from_u32)
                        } else {
                            None
                        }
                    } else if normalized_digits.len() <= 7 {
                        normalized_digits
                            .parse::<u32>()
                            .ok()
                            .and_then(char::from_u32)
                    } else {
                        None
                    };
                    if let Some(ch) = decoded_char {
                        out.push(ch);
                        i = if digits_end < bytes.len() && bytes[digits_end] == b';' {
                            digits_end + 1
                        } else {
                            digits_end
                        };
                        continue;
                    }
                }
            } else if bytes[i + 1].is_ascii_alphabetic() {
                let mut name_end = i + 1;
                while name_end < bytes.len()
                    && name_end - (i + 1) < 16
                    && bytes[name_end].is_ascii_alphabetic()
                {
                    name_end += 1;
                }
                let entity = &input[i + 1..name_end];
                if name_end < bytes.len() && bytes[name_end] == b';' {
                    let decoded_char = match entity.to_ascii_lowercase().as_str() {
                        "colon" => Some(':'),
                        "tab" => Some('\t'),
                        "newline" => Some('\n'),
                        "amp" => Some('&'),
                        _ => None,
                    };
                    if let Some(ch) = decoded_char {
                        out.push(ch);
                        i = name_end + 1;
                        continue;
                    }
                } else if entity.eq_ignore_ascii_case("amp")
                    && !bytes
                        .get(name_end)
                        .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'=')
                {
                    // HTML5 legacy named character reference: `&amp` decodes to `&` without a
                    // trailing semicolon unless followed by ASCII alphanumeric or `=`.
                    out.push('&');
                    i = name_end;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn normalize_url_for_scheme_inspection(raw: &str) -> (String, bool) {
    let mut cur = raw.to_owned();
    let mut converged = false;
    for _ in 0..16 {
        let ent = decode_basic_html_entities_for_url_check(&cur);
        let pct = percent_decode_once(&ent).unwrap_or(ent);
        let stripped: String = pct
            .chars()
            .filter(|c| !c.is_control() && !c.is_ascii_whitespace())
            .collect();
        if stripped == cur {
            converged = true;
            break;
        }
        cur = stripped;
    }
    let lower = cur.to_ascii_lowercase();
    let fail_closed = !converged
        && (lower.contains("&#")
            || lower.contains("&colon")
            || lower.contains("&amp")
            || lower.contains('%'));
    (lower, fail_closed)
}

fn extract_url_scheme(normalized_lower: &str) -> Option<&str> {
    let colon_idx = normalized_lower.find(':')?;
    let slash_idx = normalized_lower.find('/').unwrap_or(usize::MAX);
    let hash_idx = normalized_lower.find('#').unwrap_or(usize::MAX);
    if colon_idx > slash_idx || colon_idx > hash_idx || colon_idx == 0 {
        return None;
    }
    let candidate = &normalized_lower[..colon_idx];
    let mut chars = candidate.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        Some(candidate)
    } else {
        None
    }
}

fn has_url_scheme(raw: &str) -> bool {
    let (norm, fail_closed) = normalize_url_for_scheme_inspection(raw);
    fail_closed || extract_url_scheme(&norm).is_some()
}

#[derive(Clone)]
enum ClassifiedUrl {
    Internal {
        target: String,
        fragment: Option<String>,
    },
    Blocked(BlockedUrlReason),
}

struct CachedRefLink {
    raw_url: String,
    classified: ClassifiedUrl,
    image_block_reason: BlockedUrlReason,
}

enum ResolvedRefLink {
    Internal {
        target: String,
        fragment: Option<String>,
    },
    InternalOverBudget,
    Blocked {
        display_target: String,
        reason: BlockedUrlReason,
    },
}

fn exceeds_markdown_line_limit(raw: &str, max_lines: usize) -> bool {
    let mut lines = 1usize;
    for &b in raw.as_bytes() {
        if b == b'\n' {
            lines += 1;
            if lines > max_lines {
                return true;
            }
        }
    }
    false
}

fn classify_markdown_url(raw: &str) -> ClassifiedUrl {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ClassifiedUrl::Blocked(BlockedUrlReason::InvalidPath);
    }

    let (norm, fail_closed) = normalize_url_for_scheme_inspection(trimmed);
    if fail_closed {
        return ClassifiedUrl::Blocked(BlockedUrlReason::DangerousScheme);
    }
    if norm.starts_with("//") || norm.starts_with("\\\\") || trimmed.starts_with('\\') {
        return ClassifiedUrl::Blocked(BlockedUrlReason::ExternalNetwork);
    }
    if let Some(scheme) = extract_url_scheme(&norm) {
        return match scheme {
            "javascript" | "vbscript" | "data" | "blob" | "file" => {
                ClassifiedUrl::Blocked(BlockedUrlReason::DangerousScheme)
            }
            _ => ClassifiedUrl::Blocked(BlockedUrlReason::ExternalNetwork),
        };
    }
    // Fail closed if raw or normalized contains `:` before `/` or `#` (e.g., Windows drive or malformed scheme).
    let before_delim = norm.split(['/', '#']).next().unwrap_or("");
    if before_delim.contains(':') {
        return ClassifiedUrl::Blocked(BlockedUrlReason::DangerousScheme);
    }
    if trimmed.chars().any(char::is_control)
        || trimmed.contains('\\')
        || norm.contains('\\')
        || contains_encoded_traversal_or_separator(trimmed)
        || contains_encoded_traversal_or_separator(&norm)
        || decode_percent_strict_bounded(trimmed).is_err()
        || (!trimmed.contains("..") && norm.contains(".."))
    {
        return ClassifiedUrl::Blocked(BlockedUrlReason::InvalidPath);
    }

    if let Some(raw_frag) = trimmed.strip_prefix('#') {
        let mut seen = BTreeMap::new();
        let slug = slugify_heading(raw_frag, &mut seen);
        return ClassifiedUrl::Internal {
            target: format!("#{slug}"),
            fragment: Some(slug),
        };
    }

    let (path_part, frag) = match trimmed.split_once('#') {
        Some((p, f)) => {
            let mut seen = BTreeMap::new();
            let slug = if f.trim().is_empty() {
                None
            } else {
                Some(slugify_heading(f, &mut seen))
            };
            (p.trim(), slug)
        }
        None => (trimmed, None),
    };

    ClassifiedUrl::Internal {
        target: path_part.to_owned(),
        fragment: frag,
    }
}

struct ParserState {
    seen_slugs: BTreeMap<String, usize>,
    toc: Vec<WikiTocEntryDto>,
    ref_links: BTreeMap<String, CachedRefLink>,
    max_ref_key_len: usize,
    total_ref_def_bytes: usize,
    inline_url_bytes: usize,
    table_cell_count: usize,
    first_h1: Option<String>,
    blocked_external_count: usize,
    block_count: usize,
    inline_node_count: usize,
}

impl ParserState {
    fn new() -> Self {
        Self {
            seen_slugs: BTreeMap::new(),
            toc: Vec::new(),
            ref_links: BTreeMap::new(),
            max_ref_key_len: 0,
            total_ref_def_bytes: 0,
            inline_url_bytes: 0,
            table_cell_count: 0,
            first_h1: None,
            blocked_external_count: 0,
            block_count: 0,
            inline_node_count: 0,
        }
    }

    fn try_consume_inline_node(&mut self) -> bool {
        if self.inline_node_count >= MAX_MARKDOWN_INLINE_NODES {
            return false;
        }
        self.inline_node_count += 1;
        true
    }

    fn try_consume_inline_url_bytes(&mut self, len: usize) -> bool {
        let next = self.inline_url_bytes.saturating_add(len);
        if next > MAX_TOTAL_INLINE_URL_BYTES {
            return false;
        }
        self.inline_url_bytes = next;
        true
    }
}

fn sanitize_code_language(raw: &str) -> Option<String> {
    let token = raw.split_whitespace().next().unwrap_or("");
    let cleaned: String = token
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '#' | '.' | '-'))
        .take(32)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn is_horizontal_rule(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.len() < 3 {
        return false;
    }
    let mut marker: Option<char> = None;
    let mut count = 0usize;
    for ch in trimmed.chars() {
        if ch.is_whitespace() {
            continue;
        }
        if !matches!(ch, '-' | '*' | '_') {
            return false;
        }
        if let Some(m) = marker {
            if m != ch {
                return false;
            }
        } else {
            marker = Some(ch);
        }
        count += 1;
    }
    count >= 3
}

fn parse_fence_open(line: &str) -> Option<(char, usize, Option<String>)> {
    let trimmed = line.trim_start_matches(' ');
    let leading_spaces = line.len() - trimmed.len();
    if leading_spaces > 3 {
        return None;
    }
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    let info = trimmed[count..].trim();
    if first == '`' && info.contains('`') {
        return None;
    }
    Some((first, count, sanitize_code_language(info)))
}

fn is_fence_close(line: &str, marker: char, min_len: usize) -> bool {
    let trimmed = line.trim_start_matches(' ');
    let leading_spaces = line.len() - trimmed.len();
    if leading_spaces > 3 {
        return false;
    }
    let count = trimmed.chars().take_while(|&c| c == marker).count();
    count >= min_len && trimmed[count..].trim().is_empty()
}

fn parse_atx_heading(line: &str) -> Option<(u8, &str)> {
    let trimmed = line.trim_start_matches(' ');
    if line.len() - trimmed.len() > 3 {
        return None;
    }
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let mut content = rest.trim();
    if let Some(stripped) = content.strip_suffix('#') {
        let candidate = stripped.trim_end_matches('#');
        if candidate.is_empty() || candidate.ends_with(' ') || candidate.ends_with('\t') {
            content = candidate.trim_end();
        }
    }
    Some((u8::try_from(hashes).unwrap_or(6), content))
}

fn is_quoted_ref_title(s: &str) -> bool {
    let t = s.trim();
    t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('(') && t.ends_with(')')))
}

fn parse_ref_link_def(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') {
        return None;
    }
    let close_bracket = trimmed.find("]:")?;
    let label = trimmed[1..close_bracket].trim().to_ascii_lowercase();
    if label.is_empty()
        || label.len() > MAX_REF_KEY_BYTES
        || label.contains('[')
        || label.contains(']')
    {
        return None;
    }
    let rest = trimmed[close_bracket + 2..].trim();
    if rest.is_empty() {
        return None;
    }
    let url = if let Some(inner) = rest.strip_prefix('<') {
        inner.split('>').next().unwrap_or("").trim().to_owned()
    } else if let Some(ws_idx) = rest.find(char::is_whitespace) {
        let trailing = rest[ws_idx..].trim_start();
        if is_quoted_ref_title(trailing) {
            rest[..ws_idx].to_owned()
        } else {
            // Preserve embedded tabs/whitespace when trailing text is not a valid quoted title
            // so obfuscated URLs like `[r]: java\tscript:alert(1)` are blocked instead of truncated.
            rest.to_owned()
        }
    } else {
        rest.to_owned()
    };
    if url.is_empty() || url.len() > MAX_REF_URL_BYTES {
        None
    } else {
        Some((label, url))
    }
}

fn split_table_cells(line: &str) -> Vec<String> {
    let mut trimmed = line.trim();
    if let Some(s) = trimmed.strip_prefix('|') {
        trimmed = s;
    }
    if let Some(s) = trimmed.strip_suffix('|')
        && !s.ends_with('\\')
    {
        trimmed = s;
    }
    let mut cells = Vec::new();
    let mut current = String::new();
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'|') {
            current.push('|');
            let _ = chars.next();
        } else if ch == '|' {
            cells.push(current.trim().to_owned());
            current.clear();
            if cells.len() >= MAX_TABLE_COLUMNS {
                break;
            }
        } else {
            current.push(ch);
        }
    }
    if cells.len() < MAX_TABLE_COLUMNS {
        cells.push(current.trim().to_owned());
    }
    cells
}

fn parse_table_separator(line: &str) -> Option<Vec<TableAlignment>> {
    if !line.contains('|') && !line.contains('-') {
        return None;
    }
    let cells = split_table_cells(line);
    if cells.is_empty() {
        return None;
    }
    let mut alignments = Vec::with_capacity(cells.len());
    for cell in cells {
        let c = cell.trim();
        if c.is_empty() {
            return None;
        }
        let left = c.starts_with(':');
        let right = c.ends_with(':');
        let inner = c.trim_matches(':');
        if inner.is_empty() || !inner.chars().all(|ch| ch == '-') {
            return None;
        }
        let align = match (left, right) {
            (true, true) => TableAlignment::Center,
            (true, false) => TableAlignment::Left,
            (false, true) => TableAlignment::Right,
            (false, false) => TableAlignment::None,
        };
        alignments.push(align);
    }
    Some(alignments)
}

struct ParsedListMarker<'a> {
    indent: usize,
    ordered: bool,
    start: u32,
    checked: Option<bool>,
    content: &'a str,
}

fn parse_list_marker(line: &str) -> Option<ParsedListMarker<'_>> {
    let indent = line.bytes().take_while(|&b| b == b' ').count();
    if indent > 3 {
        return None;
    }
    let rest = &line[indent..];

    let (ordered, start, after_marker) = if let Some(after) = rest
        .strip_prefix("- ")
        .or_else(|| rest.strip_prefix("* "))
        .or_else(|| rest.strip_prefix("+ "))
    {
        (false, 1u32, after)
    } else {
        let digits_len = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len == 0 || digits_len > 9 {
            return None;
        }
        let delim = rest.as_bytes().get(digits_len).copied()?;
        if delim != b'.' && delim != b')' {
            return None;
        }
        let after_delim = &rest[digits_len + 1..];
        let after = after_delim.strip_prefix(' ')?;
        let num = rest[..digits_len].parse::<u32>().ok()?;
        (true, num, after)
    };

    let (checked, content) = if let Some(c) = after_marker.strip_prefix("[ ] ") {
        (Some(false), c)
    } else if let Some(c) = after_marker
        .strip_prefix("[x] ")
        .or_else(|| after_marker.strip_prefix("[X] "))
    {
        (Some(true), c)
    } else if after_marker == "[ ]" {
        (Some(false), "")
    } else if after_marker == "[x]" || after_marker == "[X]" {
        (Some(true), "")
    } else {
        (None, after_marker)
    };

    Some(ParsedListMarker {
        indent,
        ordered,
        start,
        checked,
        content,
    })
}

fn parse_callout_header(first_line: &str) -> Option<(CalloutKind, &str)> {
    let trimmed = first_line.trim();
    let rest = trimmed.strip_prefix("[!")?;
    let end = rest.find(']')?;
    let kind_str = &rest[..end];
    let kind = match kind_str.to_ascii_uppercase().as_str() {
        "NOTE" => CalloutKind::Note,
        "TIP" => CalloutKind::Tip,
        "IMPORTANT" => CalloutKind::Important,
        "WARNING" => CalloutKind::Warning,
        "CAUTION" => CalloutKind::Caution,
        _ => return None,
    };
    Some((kind, rest[end + 1..].trim()))
}

fn flatten_inlines_plain_text(inlines: &[MarkdownInlineDto]) -> String {
    let mut out = String::new();
    for node in inlines {
        match node {
            MarkdownInlineDto::Text { text } => out.push_str(text),
            MarkdownInlineDto::Strong { children }
            | MarkdownInlineDto::Emphasis { children }
            | MarkdownInlineDto::Strikethrough { children } => {
                out.push_str(&flatten_inlines_plain_text(children));
            }
            MarkdownInlineDto::Code { code } => out.push_str(code),
            MarkdownInlineDto::InternalLink { label, .. } => {
                out.push_str(&flatten_inlines_plain_text(label));
            }
            MarkdownInlineDto::BlockedExternalLink { label, .. } => out.push_str(label),
            MarkdownInlineDto::BlockedImage { alt, .. } => out.push_str(alt),
            MarkdownInlineDto::LineBreak => out.push(' '),
        }
    }
    out
}

fn push_text(out: &mut Vec<MarkdownInlineDto>, s: &str) {
    if s.is_empty() {
        return;
    }
    if let Some(MarkdownInlineDto::Text { text }) = out.last_mut() {
        text.push_str(s);
    } else {
        out.push(MarkdownInlineDto::Text { text: s.to_owned() });
    }
}

/// Monotonic forward delimiter cursor guaranteeing amortized `O(n)` lookaheads across `parse_inlines`.
struct NextFinder {
    pos: Option<usize>,
    initialized: bool,
}

impl NextFinder {
    const fn new() -> Self {
        Self {
            pos: None,
            initialized: false,
        }
    }

    fn find_from(&mut self, haystack: &str, from: usize, needle: &str) -> Option<usize> {
        if from > haystack.len() {
            return None;
        }
        if self.initialized {
            match self.pos {
                None => return None,
                Some(p) if p >= from => return Some(p),
                Some(_) => {}
            }
        }
        self.initialized = true;
        self.pos = haystack[from..].find(needle).map(|rel| from + rel);
        self.pos
    }
}

/// Lazy `O(n)` index of exact-length maximal backtick runs (`CommonMark` §6.1).
/// Guarantees amortized `O(1)` closing-run lookup and prevents quadratic CPU/heap blowup on
/// unclosed or strictly decreasing backtick runs.
struct BacktickRunIndex {
    runs_by_len: HashMap<usize, Vec<usize>>,
    cursors: HashMap<usize, usize>,
}

impl BacktickRunIndex {
    fn build(input: &str) -> Self {
        let bytes = input.as_bytes();
        let mut runs_by_len: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut k = 0usize;
        while k < bytes.len() {
            if bytes[k] == b'`' {
                let start = k;
                while k < bytes.len() && bytes[k] == b'`' {
                    k += 1;
                }
                runs_by_len.entry(k - start).or_default().push(start);
            } else {
                k += 1;
            }
        }
        Self {
            runs_by_len,
            cursors: HashMap::new(),
        }
    }

    fn find_next_exact_run(&mut self, len: usize, min_pos: usize) -> Option<usize> {
        let positions = self.runs_by_len.get(&len)?;
        let cursor = self.cursors.entry(len).or_insert(0);
        while *cursor < positions.len() && positions[*cursor] < min_pos {
            *cursor += 1;
        }
        positions.get(*cursor).copied()
    }
}

/// Computes exact matching `(` -> `)` byte indices in a single linear `O(n)` pass, respecting `\` escapes.
fn compute_paren_matches(input: &str) -> HashMap<usize, usize> {
    let bytes = input.as_bytes();
    let mut stack: Vec<usize> = Vec::new();
    let mut matches: HashMap<usize, usize> = HashMap::new();
    let mut k = 0usize;
    while k < bytes.len() {
        if bytes[k] == b'\\' && k + 1 < bytes.len() {
            k += 2;
            continue;
        }
        if bytes[k] == b'(' {
            stack.push(k);
        } else if bytes[k] == b')'
            && let Some(open_idx) = stack.pop()
        {
            matches.insert(open_idx, k);
        }
        k += 1;
    }
    matches
}

fn find_balanced_closing_paren_bounded(
    input: &str,
    open_paren_idx: usize,
    paren_cache: &mut Option<HashMap<usize, usize>>,
) -> Option<usize> {
    if let Some(cache) = paren_cache.as_ref() {
        return cache.get(&open_paren_idx).copied();
    }
    let bytes = input.as_bytes();
    let mut depth = 0usize;
    let mut k = open_paren_idx + 1;
    let scan_limit = (open_paren_idx + 1 + 128).min(bytes.len());
    while k < scan_limit {
        if bytes[k] == b'\\' && k + 1 < bytes.len() {
            k += 2;
            continue;
        }
        if bytes[k] == b'(' {
            depth += 1;
        } else if bytes[k] == b')' {
            if depth == 0 {
                return Some(k);
            }
            depth -= 1;
        }
        k += 1;
    }
    if scan_limit == bytes.len() {
        return None;
    }
    let cache = compute_paren_matches(input);
    let hit = cache.get(&open_paren_idx).copied();
    *paren_cache = Some(cache);
    hit
}

fn extract_inline_link_destination(raw_field: &str) -> &str {
    let trimmed = raw_field.trim();
    if let Some(stripped) = trimmed.strip_prefix('<') {
        return stripped.split('>').next().unwrap_or("").trim();
    }
    // Strip optional trailing quoted title (`"..."` or `'...'`) ONLY when preceded by space,
    // preserving embedded tabs/control whitespace inside obfuscated URLs like `JaVa\tScRiPt:...`.
    for quote in ['"', '\''] {
        if let Some(q_idx) = trimmed.find(quote)
            && q_idx > 0
            && trimmed.ends_with(quote)
            && trimmed[..q_idx].ends_with(' ')
        {
            return trimmed[..q_idx].trim_end();
        }
    }
    trimmed
}

#[allow(clippy::too_many_lines)]
fn parse_inlines(input: &str, state: &mut ParserState, depth: usize) -> Vec<MarkdownInlineDto> {
    if depth >= MAX_MARKDOWN_NESTING_DEPTH || state.inline_node_count >= MAX_MARKDOWN_INLINE_NODES {
        return if input.is_empty() {
            Vec::new()
        } else {
            vec![MarkdownInlineDto::Text {
                text: input.to_owned(),
            }]
        };
    }

    let mut out: Vec<MarkdownInlineDto> = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;

    // Monotonic O(n) lookahead cursors + lazy paren/backtick indices prevent quadratic CPU/heap blowup.
    let mut next_open_bracket = NextFinder::new();
    let mut next_rbracket = NextFinder::new();
    let mut next_ref_rbracket = NextFinder::new();
    let mut next_rparen = NextFinder::new();
    let mut next_double_rbracket = NextFinder::new();
    let mut next_newline = NextFinder::new();
    let mut next_open_angle = NextFinder::new();
    let mut next_gt = NextFinder::new();
    let mut next_bold_star = NextFinder::new();
    let mut next_bold_under = NextFinder::new();
    let mut next_strike_tilde = NextFinder::new();
    let mut next_em_star = NextFinder::new();
    let mut next_em_under = NextFinder::new();
    let mut backtick_index: Option<BacktickRunIndex> = None;
    let mut paren_cache: Option<HashMap<usize, usize>> = None;

    while i < bytes.len() {
        if state.inline_node_count >= MAX_MARKDOWN_INLINE_NODES {
            push_text(&mut out, &input[i..]);
            break;
        }
        let rest = &input[i..];

        // 1. Backslash escape
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let next_ch = input[i + 1..].chars().next().unwrap_or('\\');
            if next_ch.is_ascii_punctuation() {
                let mut buf = [0u8; 4];
                push_text(&mut out, next_ch.encode_utf8(&mut buf));
                i += 1 + next_ch.len_utf8();
                continue;
            }
        }

        // 2. Inline code span (CommonMark §6.1: backtick strings are atomic and match exact length)
        if bytes[i] == b'`' {
            let tick_count = rest.bytes().take_while(|&b| b == b'`').count();
            let close_abs = backtick_index
                .get_or_insert_with(|| BacktickRunIndex::build(input))
                .find_next_exact_run(tick_count, i + tick_count);
            if let Some(close_abs) = close_abs {
                let code_raw = &input[i + tick_count..close_abs];
                let code = if code_raw.len() >= 2
                    && code_raw.starts_with(' ')
                    && code_raw.ends_with(' ')
                    && !code_raw.trim().is_empty()
                {
                    &code_raw[1..code_raw.len() - 1]
                } else {
                    code_raw
                };
                let _ = state.try_consume_inline_node();
                out.push(MarkdownInlineDto::Code {
                    code: code.to_owned(),
                });
                i = close_abs + tick_count;
                continue;
            }
            push_text(&mut out, &rest[..tick_count]);
            i += tick_count;
            continue;
        }

        // 3. Blocked image `![alt](src)`, reference-style `![alt][ref]` / `![alt][]`, or shortcut `![ref]`
        if rest.starts_with("![")
            && let Some(alt_end_abs) = next_rbracket.find_from(input, i + 2, "]")
        {
            let alt = &input[i + 2..alt_end_abs];
            let after_alt_idx = alt_end_abs + 1;
            let after_alt = &input[after_alt_idx..];
            if after_alt.starts_with('(')
                && let Some(url_end_abs) = next_rparen.find_from(input, after_alt_idx + 1, ")")
            {
                let raw_src =
                    extract_inline_link_destination(&input[after_alt_idx + 1..url_end_abs]);
                let reason = match classify_markdown_url(raw_src) {
                    ClassifiedUrl::Blocked(r) => r,
                    ClassifiedUrl::Internal { .. } => BlockedUrlReason::ExternalMediaPolicy,
                };
                state.blocked_external_count += 1;
                let _ = state.try_consume_inline_node();
                let display_src = if state.try_consume_inline_url_bytes(raw_src.len()) {
                    raw_src.to_owned()
                } else {
                    String::new()
                };
                out.push(MarkdownInlineDto::BlockedImage {
                    alt: alt.to_owned(),
                    display_src,
                    reason,
                });
                i = url_end_abs + 1;
                continue;
            }
            if after_alt.starts_with('[')
                && let Some(ref_end_abs) =
                    next_ref_rbracket.find_from(input, after_alt_idx + 1, "]")
            {
                let ref_span = &input[after_alt_idx + 1..ref_end_abs];
                let ref_key_raw = if ref_span.len() <= MAX_REF_KEY_BYTES {
                    ref_span.trim()
                } else {
                    ""
                };
                let key_src = if ref_key_raw.is_empty() {
                    if alt.len() <= MAX_REF_KEY_BYTES {
                        alt.trim()
                    } else {
                        ""
                    }
                } else {
                    ref_key_raw
                };
                let cached_hit = if !state.ref_links.is_empty()
                    && !key_src.is_empty()
                    && key_src.len() <= state.max_ref_key_len
                {
                    let lookup_key = key_src.to_ascii_lowercase();
                    state.ref_links.get(&lookup_key).map(|cached| {
                        let within_budget =
                            state.inline_url_bytes.saturating_add(cached.raw_url.len())
                                <= MAX_TOTAL_INLINE_URL_BYTES;
                        let url = if within_budget {
                            Some(cached.raw_url.clone())
                        } else {
                            None
                        };
                        (url, cached.image_block_reason)
                    })
                } else {
                    None
                };
                let (display_src, reason) = if let Some((maybe_url, reason)) = cached_hit {
                    let display_src = match maybe_url {
                        Some(url) => {
                            state.inline_url_bytes =
                                state.inline_url_bytes.saturating_add(url.len());
                            url
                        }
                        None => String::new(),
                    };
                    (display_src, reason)
                } else {
                    let reason = match classify_markdown_url(key_src) {
                        ClassifiedUrl::Blocked(r) => r,
                        ClassifiedUrl::Internal { .. } => BlockedUrlReason::ExternalMediaPolicy,
                    };
                    let display_src = if state.try_consume_inline_url_bytes(key_src.len()) {
                        key_src.to_owned()
                    } else {
                        String::new()
                    };
                    (display_src, reason)
                };
                state.blocked_external_count += 1;
                let _ = state.try_consume_inline_node();
                out.push(MarkdownInlineDto::BlockedImage {
                    alt: alt.to_owned(),
                    display_src,
                    reason,
                });
                i = ref_end_abs + 1;
                continue;
            }
            if !state.ref_links.is_empty()
                && alt.len() <= MAX_REF_KEY_BYTES
                && next_open_bracket
                    .find_from(input, i + 2, "[")
                    .is_none_or(|lb| lb >= alt_end_abs)
            {
                let trimmed_alt = alt.trim();
                if !trimmed_alt.is_empty() && trimmed_alt.len() <= state.max_ref_key_len {
                    let shortcut_key = trimmed_alt.to_ascii_lowercase();
                    let cached_hit = state.ref_links.get(&shortcut_key).map(|cached| {
                        let within_budget =
                            state.inline_url_bytes.saturating_add(cached.raw_url.len())
                                <= MAX_TOTAL_INLINE_URL_BYTES;
                        let url = if within_budget {
                            Some(cached.raw_url.clone())
                        } else {
                            None
                        };
                        (url, cached.image_block_reason)
                    });
                    if let Some((maybe_url, reason)) = cached_hit {
                        let display_src = match maybe_url {
                            Some(url) => {
                                state.inline_url_bytes =
                                    state.inline_url_bytes.saturating_add(url.len());
                                url
                            }
                            None => String::new(),
                        };
                        state.blocked_external_count += 1;
                        let _ = state.try_consume_inline_node();
                        out.push(MarkdownInlineDto::BlockedImage {
                            alt: alt.to_owned(),
                            display_src,
                            reason,
                        });
                        i = after_alt_idx;
                        continue;
                    }
                }
            }
        }

        // 4. Wikilink `[[target|label]]`
        if rest.starts_with("[[")
            && let Some(close_abs) = next_double_rbracket.find_from(input, i + 2, "]]")
        {
            let has_nl_before_close = next_newline
                .find_from(input, i + 2, "\n")
                .is_some_and(|nl| nl < close_abs);
            let inner = &input[i + 2..close_abs];
            if !has_nl_before_close && !inner.trim().is_empty() {
                let (raw_target, custom_label) = match inner.split_once('|') {
                    Some((t, l)) => (t.trim(), Some(l.trim())),
                    None => (inner.trim(), None),
                };
                match classify_markdown_url(raw_target) {
                    ClassifiedUrl::Internal { target, fragment } => {
                        let label_text = custom_label
                            .filter(|l| !l.is_empty())
                            .unwrap_or(raw_target)
                            .to_owned();
                        let _ = state.try_consume_inline_node();
                        if state.try_consume_inline_url_bytes(target.len()) {
                            out.push(MarkdownInlineDto::InternalLink {
                                label: vec![MarkdownInlineDto::Text { text: label_text }],
                                target,
                                is_wikilink: true,
                                fragment,
                            });
                        } else {
                            out.push(MarkdownInlineDto::Text { text: label_text });
                        }
                    }
                    ClassifiedUrl::Blocked(reason) => {
                        state.blocked_external_count += 1;
                        let _ = state.try_consume_inline_node();
                        let display_target = if state.try_consume_inline_url_bytes(raw_target.len())
                        {
                            raw_target.to_owned()
                        } else {
                            String::new()
                        };
                        out.push(MarkdownInlineDto::BlockedExternalLink {
                            label: custom_label.unwrap_or(raw_target).to_owned(),
                            display_target,
                            reason,
                        });
                    }
                }
                i = close_abs + 2;
                continue;
            }
        }

        // 5. Markdown inline or reference link `[label](url)` or `[label][ref]`
        if bytes[i] == b'['
            && let Some(label_end_abs) = next_rbracket.find_from(input, i + 1, "]")
        {
            let label_raw = &input[i + 1..label_end_abs];
            let after_label_idx = label_end_abs + 1;
            let after_label = &input[after_label_idx..];
            if after_label.starts_with('(')
                && let Some(url_end_abs) =
                    find_balanced_closing_paren_bounded(input, after_label_idx, &mut paren_cache)
            {
                let raw_url =
                    extract_inline_link_destination(&input[after_label_idx + 1..url_end_abs]);
                match classify_markdown_url(raw_url) {
                    ClassifiedUrl::Internal { target, fragment } => {
                        let _ = state.try_consume_inline_node();
                        let label = parse_inlines(label_raw, state, depth + 1);
                        if state.try_consume_inline_url_bytes(target.len()) {
                            out.push(MarkdownInlineDto::InternalLink {
                                label,
                                target,
                                is_wikilink: false,
                                fragment,
                            });
                        } else {
                            out.extend(label);
                        }
                    }
                    ClassifiedUrl::Blocked(reason) => {
                        state.blocked_external_count += 1;
                        let _ = state.try_consume_inline_node();
                        let display_target = if state.try_consume_inline_url_bytes(raw_url.len()) {
                            raw_url.to_owned()
                        } else {
                            String::new()
                        };
                        out.push(MarkdownInlineDto::BlockedExternalLink {
                            label: label_raw.to_owned(),
                            display_target,
                            reason,
                        });
                    }
                }
                i = url_end_abs + 1;
                continue;
            } else if !state.ref_links.is_empty()
                && after_label.starts_with('[')
                && next_open_bracket
                    .find_from(input, i + 1, "[")
                    .is_none_or(|lb| lb >= label_end_abs)
                && let Some(ref_end_abs) =
                    next_ref_rbracket.find_from(input, after_label_idx + 1, "]")
                && ref_end_abs - (after_label_idx + 1) <= MAX_REF_KEY_BYTES
            {
                let ref_key_raw = input[after_label_idx + 1..ref_end_abs].trim();
                let key_src = if ref_key_raw.is_empty() {
                    if label_raw.len() <= MAX_REF_KEY_BYTES {
                        label_raw.trim()
                    } else {
                        ""
                    }
                } else {
                    ref_key_raw
                };
                if !key_src.is_empty() && key_src.len() <= state.max_ref_key_len {
                    let lookup_key = key_src.to_ascii_lowercase();
                    let resolved =
                        state
                            .ref_links
                            .get(&lookup_key)
                            .map(|cached| match &cached.classified {
                                ClassifiedUrl::Internal { target, fragment } => {
                                    if state.inline_url_bytes.saturating_add(target.len())
                                        <= MAX_TOTAL_INLINE_URL_BYTES
                                    {
                                        ResolvedRefLink::Internal {
                                            target: target.clone(),
                                            fragment: fragment.clone(),
                                        }
                                    } else {
                                        ResolvedRefLink::InternalOverBudget
                                    }
                                }
                                ClassifiedUrl::Blocked(reason) => {
                                    let display_target = if state
                                        .inline_url_bytes
                                        .saturating_add(cached.raw_url.len())
                                        <= MAX_TOTAL_INLINE_URL_BYTES
                                    {
                                        cached.raw_url.clone()
                                    } else {
                                        String::new()
                                    };
                                    ResolvedRefLink::Blocked {
                                        display_target,
                                        reason: *reason,
                                    }
                                }
                            });
                    if let Some(resolved) = resolved {
                        match resolved {
                            ResolvedRefLink::Internal { target, fragment } => {
                                state.inline_url_bytes =
                                    state.inline_url_bytes.saturating_add(target.len());
                                let _ = state.try_consume_inline_node();
                                let label = parse_inlines(label_raw, state, depth + 1);
                                out.push(MarkdownInlineDto::InternalLink {
                                    label,
                                    target,
                                    is_wikilink: false,
                                    fragment,
                                });
                            }
                            ResolvedRefLink::InternalOverBudget => {
                                let _ = state.try_consume_inline_node();
                                let label = parse_inlines(label_raw, state, depth + 1);
                                out.extend(label);
                            }
                            ResolvedRefLink::Blocked {
                                display_target,
                                reason,
                            } => {
                                state.inline_url_bytes =
                                    state.inline_url_bytes.saturating_add(display_target.len());
                                state.blocked_external_count += 1;
                                let _ = state.try_consume_inline_node();
                                out.push(MarkdownInlineDto::BlockedExternalLink {
                                    label: label_raw.to_owned(),
                                    display_target,
                                    reason,
                                });
                            }
                        }
                        i = ref_end_abs + 1;
                        continue;
                    }
                }
            }
        }

        // 6. Angle-bracket autolink `<scheme:...>` -> ALWAYS neutralized as BlockedExternalLink!
        //    Per CommonMark §6.5, an autolink cannot contain `<`, whitespace, or newlines.
        //    Raw HTML tags (`<script>`, `<img ...>`, `<svg ...>`, `<iframe>`) do NOT have `:`
        //    before space/`>` and fall through to literal Text.
        if bytes[i] == b'<'
            && let Some(gt_abs) = next_gt.find_from(input, i + 1, ">")
        {
            let span_len = gt_abs - (i + 1);
            let has_nested_lt = next_open_angle
                .find_from(input, i + 1, "<")
                .is_some_and(|lt| lt < gt_abs);
            if span_len > 0 && span_len <= MAX_AUTOLINK_BYTES && !has_nested_lt {
                let candidate = &input[i + 1..gt_abs];
                if !candidate.chars().any(char::is_whitespace) && has_url_scheme(candidate) {
                    let reason = match classify_markdown_url(candidate) {
                        ClassifiedUrl::Blocked(r) => r,
                        ClassifiedUrl::Internal { .. } => BlockedUrlReason::ExternalNetwork,
                    };
                    state.blocked_external_count += 1;
                    let _ = state.try_consume_inline_node();
                    let display_target = if state.try_consume_inline_url_bytes(candidate.len()) {
                        candidate.to_owned()
                    } else {
                        String::new()
                    };
                    out.push(MarkdownInlineDto::BlockedExternalLink {
                        label: candidate.to_owned(),
                        display_target,
                        reason,
                    });
                    i = gt_abs + 1;
                    continue;
                }
            }
        }

        // 7. Strong `**...**` or `__...__`
        if (rest.starts_with("**") || rest.starts_with("__")) && rest.len() > 4 {
            let is_star = bytes[i] == b'*';
            let delim = if is_star { "**" } else { "__" };
            let end_opt = if is_star {
                next_bold_star.find_from(input, i + 2, delim)
            } else {
                next_bold_under.find_from(input, i + 2, delim)
            };
            if let Some(end_abs) = end_opt
                && end_abs > i + 2
            {
                let _ = state.try_consume_inline_node();
                let children = parse_inlines(&input[i + 2..end_abs], state, depth + 1);
                out.push(MarkdownInlineDto::Strong { children });
                i = end_abs + 2;
                continue;
            }
        }

        // 8. Strikethrough `~~...~~`
        if rest.starts_with("~~")
            && rest.len() > 4
            && let Some(end_abs) = next_strike_tilde.find_from(input, i + 2, "~~")
            && end_abs > i + 2
        {
            let _ = state.try_consume_inline_node();
            let children = parse_inlines(&input[i + 2..end_abs], state, depth + 1);
            out.push(MarkdownInlineDto::Strikethrough { children });
            i = end_abs + 2;
            continue;
        }

        // 9. Emphasis `*...*` or `_..._`
        if (bytes[i] == b'*' || bytes[i] == b'_') && rest.len() > 2 {
            let is_star = bytes[i] == b'*';
            let prev_is_alnum = i > 0
                && input[..i]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_alphanumeric);
            if is_star || !prev_is_alnum {
                let end_opt = if is_star {
                    next_em_star.find_from(input, i + 1, "*")
                } else {
                    next_em_under.find_from(input, i + 1, "_")
                };
                if let Some(end_abs) = end_opt
                    && end_abs > i + 1
                {
                    let inner = &input[i + 1..end_abs];
                    if !inner.starts_with(' ') && !inner.ends_with(' ') {
                        let _ = state.try_consume_inline_node();
                        let children = parse_inlines(inner, state, depth + 1);
                        out.push(MarkdownInlineDto::Emphasis { children });
                        i = end_abs + 1;
                        continue;
                    }
                }
            }
        }

        // 10. Hard line break `\n`
        if bytes[i] == b'\n' {
            let _ = state.try_consume_inline_node();
            out.push(MarkdownInlineDto::LineBreak);
            i += 1;
            continue;
        }

        // Default: literal character (raw HTML `<script>`, `<img onerror>`, etc. stays safe Text!)
        let ch = rest.chars().next().unwrap_or('\0');
        let mut buf = [0u8; 4];
        push_text(&mut out, ch.encode_utf8(&mut buf));
        i += ch.len_utf8();
    }

    out
}

/// Matches a `CommonMark` §5.1 blockquote marker: 0..=3 leading ASCII spaces followed by `'>'`,
/// stripping at most one immediately following ASCII space.
fn strip_blockquote_marker(line: &str) -> Option<&str> {
    let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 {
        return None;
    }
    let after_gt = line[leading_spaces..].strip_prefix('>')?;
    Some(after_gt.strip_prefix(' ').unwrap_or(after_gt))
}

fn is_block_starter(lines: &[(usize, &str)], idx: usize) -> bool {
    let (_, line) = lines[idx];
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return true;
    }
    if parse_fence_open(line).is_some()
        || parse_atx_heading(line).is_some()
        || is_horizontal_rule(line)
        || strip_blockquote_marker(line).is_some()
        || parse_list_marker(line).is_some()
    {
        return true;
    }
    if idx + 1 < lines.len()
        && line.contains('|')
        && parse_table_separator(lines[idx + 1].1).is_some()
    {
        return true;
    }
    false
}

#[allow(clippy::too_many_lines)]
fn parse_blocks(
    lines: &[(usize, &str)],
    state: &mut ParserState,
    depth: usize,
) -> Vec<MarkdownBlockDto> {
    let mut blocks = Vec::new();
    let mut i = 0usize;

    while i < lines.len() && state.block_count < MAX_MARKDOWN_BLOCKS {
        let prev_i = i;
        let (src_line, line) = lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() {
            i += 1;
        } else if depth == 0 && parse_ref_link_def(line).is_some() {
            // Reference link definitions already collected in pre-pass; skip them at top-level.
            i += 1;
        } else if let Some((marker, count, language)) = parse_fence_open(line) {
            // 1. Fenced code block (``` or ~~~)
            i += 1;
            let mut code_lines = Vec::new();
            while i < lines.len() {
                if is_fence_close(lines[i].1, marker, count) {
                    i += 1;
                    break;
                }
                code_lines.push(lines[i].1);
                i += 1;
            }
            state.block_count += 1;
            blocks.push(MarkdownBlockDto::CodeBlock {
                language,
                code: code_lines.join("\n"),
                source_line: src_line,
            });
        } else if line.starts_with("    ") || line.starts_with('\t') {
            // 2. Indented code block (4+ spaces or leading tab)
            let mut code_lines = Vec::new();
            while i < lines.len() {
                let l = lines[i].1;
                if let Some(stripped) = l.strip_prefix("    ") {
                    code_lines.push(stripped);
                    i += 1;
                } else if let Some(stripped) = l.strip_prefix('\t') {
                    code_lines.push(stripped);
                    i += 1;
                } else if l.trim().is_empty() {
                    code_lines.push("");
                    i += 1;
                } else {
                    break;
                }
            }
            while code_lines.last().is_some_and(|l| l.is_empty()) {
                code_lines.pop();
            }
            state.block_count += 1;
            blocks.push(MarkdownBlockDto::CodeBlock {
                language: None,
                code: code_lines.join("\n"),
                source_line: src_line,
            });
        } else if let Some((level, content)) = parse_atx_heading(line) {
            // 3. ATX Heading (H1-H6)
            let inlines = parse_inlines(content, state, 0);
            let plain_text = flatten_inlines_plain_text(&inlines);
            let slug = slugify_heading(&plain_text, &mut state.seen_slugs);
            if level == 1 && state.first_h1.is_none() && !plain_text.trim().is_empty() {
                state.first_h1 = Some(plain_text.trim().to_owned());
            }
            if level <= 4 && state.toc.len() < MAX_TOC_HEADINGS {
                state.toc.push(WikiTocEntryDto {
                    level,
                    slug: slug.clone(),
                    text: plain_text.clone(),
                    source_line: src_line,
                });
            }
            state.block_count += 1;
            blocks.push(MarkdownBlockDto::Heading {
                level,
                slug,
                inlines,
                plain_text,
                source_line: src_line,
            });
            i += 1;
        } else if is_horizontal_rule(line) {
            // 4. Horizontal Rule
            state.block_count += 1;
            blocks.push(MarkdownBlockDto::HorizontalRule {
                source_line: src_line,
            });
            i += 1;
        } else if strip_blockquote_marker(line).is_some() {
            // 5. Blockquote or GFM Callout (`> [!NOTE]` etc.)
            let mut quoted_lines: Vec<(usize, &str)> = Vec::new();
            while i < lines.len() {
                let (ql_num, ql) = lines[i];
                if let Some(stripped) = strip_blockquote_marker(ql) {
                    quoted_lines.push((ql_num, stripped));
                    i += 1;
                } else {
                    break;
                }
            }
            state.block_count += 1;
            if depth + 1 >= MAX_MARKDOWN_NESTING_DEPTH {
                let joined = quoted_lines
                    .iter()
                    .map(|(_, l)| *l)
                    .collect::<Vec<_>>()
                    .join("\n");
                blocks.push(MarkdownBlockDto::Blockquote {
                    blocks: vec![MarkdownBlockDto::Paragraph {
                        inlines: vec![MarkdownInlineDto::Text { text: joined }],
                        source_line: src_line,
                    }],
                    source_line: src_line,
                });
            } else if let Some((first_line_num, first_line_text)) = quoted_lines.first().copied()
                && let Some((kind, extra_title)) = parse_callout_header(first_line_text)
            {
                let mut inner_lines = Vec::new();
                if !extra_title.is_empty() {
                    inner_lines.push((first_line_num, extra_title));
                }
                inner_lines.extend_from_slice(&quoted_lines[1..]);
                let inner_blocks = parse_blocks(&inner_lines, state, depth + 1);
                blocks.push(MarkdownBlockDto::Callout {
                    kind,
                    blocks: inner_blocks,
                    source_line: src_line,
                });
            } else {
                let inner_blocks = parse_blocks(&quoted_lines, state, depth + 1);
                blocks.push(MarkdownBlockDto::Blockquote {
                    blocks: inner_blocks,
                    source_line: src_line,
                });
            }
        } else if i + 1 < lines.len()
            && line.contains('|')
            && let Some(alignments) = parse_table_separator(lines[i + 1].1)
        {
            // 6. GFM Pipe Table (bounded by cumulative MAX_TABLE_CELLS across all tables)
            let col_count = alignments.len();
            if state.table_cell_count.saturating_add(col_count) > MAX_TABLE_CELLS {
                i += 2;
                while i < lines.len() && !lines[i].1.trim().is_empty() && lines[i].1.contains('|') {
                    i += 1;
                }
            } else {
                state.table_cell_count += col_count;
                let raw_headers = split_table_cells(line);
                let mut headers = Vec::with_capacity(col_count);
                for col in 0..col_count {
                    let cell = raw_headers.get(col).map_or("", String::as_str);
                    headers.push(parse_inlines(cell, state, 0));
                }
                i += 2;
                let mut rows = Vec::new();
                while i < lines.len() && rows.len() < MAX_TABLE_ROWS {
                    let row_line = lines[i].1;
                    if row_line.trim().is_empty() || !row_line.contains('|') {
                        break;
                    }
                    if state.table_cell_count.saturating_add(col_count) > MAX_TABLE_CELLS {
                        break;
                    }
                    state.table_cell_count += col_count;
                    let raw_cells = split_table_cells(row_line);
                    let mut row = Vec::with_capacity(col_count);
                    for col in 0..col_count {
                        let cell = raw_cells.get(col).map_or("", String::as_str);
                        row.push(parse_inlines(cell, state, 0));
                    }
                    rows.push(row);
                    i += 1;
                }
                // Skip any remaining excess table lines so they don't re-enter as separate blocks.
                while i < lines.len() && !lines[i].1.trim().is_empty() && lines[i].1.contains('|') {
                    i += 1;
                }
                state.block_count += 1;
                blocks.push(MarkdownBlockDto::Table {
                    headers,
                    alignments,
                    rows,
                    source_line: src_line,
                });
            }
        } else if let Some(first_marker) = parse_list_marker(line) {
            // 7. Ordered / Unordered List + Task Checklists
            let base_indent = first_marker.indent;
            let ordered = first_marker.ordered;
            let start = first_marker.start;
            let mut items = Vec::new();

            while i < lines.len() && items.len() < MAX_LIST_ITEMS {
                let (item_line_num, item_line) = lines[i];
                let Some(marker) = parse_list_marker(item_line) else {
                    break;
                };
                if marker.indent != base_indent || marker.ordered != ordered {
                    break;
                }
                let checked = marker.checked;
                let first_content = marker.content;
                i += 1;

                let mut sub_lines: Vec<(usize, &str)> = Vec::new();
                while i < lines.len() {
                    let (next_num, next_line) = lines[i];
                    if next_line.trim().is_empty() {
                        break;
                    }
                    let next_indent = next_line.bytes().take_while(|&b| b == b' ').count();
                    if next_indent > base_indent {
                        let strip_n = (base_indent + 2).min(next_indent);
                        sub_lines.push((next_num, &next_line[strip_n..]));
                        i += 1;
                    } else {
                        break;
                    }
                }

                let mut item_blocks = Vec::new();
                if !first_content.is_empty() {
                    item_blocks.push(MarkdownBlockDto::Paragraph {
                        inlines: parse_inlines(first_content, state, 0),
                        source_line: item_line_num,
                    });
                }
                if !sub_lines.is_empty() {
                    if depth + 1 >= MAX_MARKDOWN_NESTING_DEPTH {
                        let joined = sub_lines
                            .iter()
                            .map(|(_, l)| *l)
                            .collect::<Vec<_>>()
                            .join("\n");
                        item_blocks.push(MarkdownBlockDto::Paragraph {
                            inlines: vec![MarkdownInlineDto::Text { text: joined }],
                            source_line: sub_lines[0].0,
                        });
                    } else {
                        item_blocks.extend(parse_blocks(&sub_lines, state, depth + 1));
                    }
                }
                items.push(MarkdownListItemDto {
                    checked,
                    source_line: item_line_num,
                    blocks: item_blocks,
                });
            }

            state.block_count += 1;
            blocks.push(MarkdownBlockDto::List {
                ordered,
                start,
                items,
                source_line: src_line,
            });
        } else {
            // 8. Paragraph
            let mut para_lines = vec![trimmed];
            i += 1;
            while i < lines.len() && !is_block_starter(lines, i) {
                if depth == 0 && parse_ref_link_def(lines[i].1).is_some() {
                    break;
                }
                para_lines.push(lines[i].1.trim());
                i += 1;
            }
            let joined = para_lines.join("\n");
            let inlines = parse_inlines(&joined, state, 0);
            state.block_count += 1;
            blocks.push(MarkdownBlockDto::Paragraph {
                inlines,
                source_line: src_line,
            });
        }

        // Strict-progress invariant: no branch in `parse_blocks` may ever spin without advancing `i`.
        debug_assert!(
            i > prev_i,
            "parse_blocks loop invariant violated: cursor failed to advance from line index {prev_i}"
        );
        if i <= prev_i {
            i = prev_i + 1;
        }
    }

    blocks
}

/// Parses raw UTF-8 Markdown into a strictly safe, zero-raw-HTML AST with frontmatter,
/// deterministic deduplicated heading anchors, and live TOC (`H1`–`H4`).
pub fn parse_markdown_document(
    raw: &str,
    fallback_title: &str,
) -> Result<ParsedMarkdownDocumentDto, DesktopError> {
    if raw.len() > DEFAULT_MAX_EDITOR_DOCUMENT_BYTES {
        return Err(DesktopError::InvalidInput(format!(
            "markdown document exceeds maximum size of {DEFAULT_MAX_EDITOR_DOCUMENT_BYTES} bytes"
        )));
    }
    if raw.as_bytes().contains(&0) {
        return Err(DesktopError::InvalidInput(
            "markdown document cannot contain NUL bytes".to_owned(),
        ));
    }
    if exceeds_markdown_line_limit(raw, MAX_MARKDOWN_LINES) {
        return Err(DesktopError::InvalidInput(format!(
            "markdown document exceeds maximum line count of {MAX_MARKDOWN_LINES}"
        )));
    }

    let (frontmatter, body, body_start_line) = extract_frontmatter_and_body(raw);
    let lines: Vec<(usize, &str)> = body
        .split('\n')
        .enumerate()
        .map(|(idx, line)| (body_start_line + idx, line.trim_end_matches('\r')))
        .collect();

    let mut state = ParserState::new();
    // Pre-pass: collect reference link definitions `[id]: url` outside fenced code blocks,
    // caching URL classification ONCE per definition and enforcing total ref-definition byte caps.
    let mut in_fence: Option<(char, usize)> = None;
    for (_, line) in &lines {
        if let Some((marker, count)) = in_fence {
            if is_fence_close(line, marker, count) {
                in_fence = None;
            }
            continue;
        }
        if let Some((marker, count, _)) = parse_fence_open(line) {
            in_fence = Some((marker, count));
            continue;
        }
        if state.ref_links.len() < 1024
            && let Some((key, url)) = parse_ref_link_def(line)
        {
            let key_len = key.len();
            let entry_bytes = key_len.saturating_add(url.len());
            if state.total_ref_def_bytes.saturating_add(entry_bytes) <= MAX_TOTAL_REF_DEF_BYTES
                && !state.ref_links.contains_key(&key)
            {
                let classified = classify_markdown_url(&url);
                let image_block_reason = match &classified {
                    ClassifiedUrl::Blocked(r) => *r,
                    ClassifiedUrl::Internal { .. } => BlockedUrlReason::ExternalMediaPolicy,
                };
                state.max_ref_key_len = state.max_ref_key_len.max(key_len);
                state.total_ref_def_bytes += entry_bytes;
                state.ref_links.insert(
                    key,
                    CachedRefLink {
                        raw_url: url,
                        classified,
                        image_block_reason,
                    },
                );
            }
        }
    }

    let blocks = parse_blocks(&lines, &mut state, 0);

    let display_title = frontmatter
        .as_ref()
        .and_then(|fm| fm.title.clone())
        .or(state.first_h1)
        .unwrap_or_else(|| fallback_title.to_owned());

    Ok(ParsedMarkdownDocumentDto {
        display_title,
        frontmatter,
        toc: state.toc,
        blocks,
        blocked_external_count: state.blocked_external_count,
    })
}

// ---------------------------------------------------------------------------
// Part C: Encrypted Wiki Page & Subpage Creation + Active Doc Parse IPC
// ---------------------------------------------------------------------------

fn default_empty_secret_text() -> SecretText {
    SecretText::new(String::new())
}

/// Request payload for `wiki_create_page` (`Deserialize` ONLY — NEVER `Serialize`).
#[derive(Deserialize)]
pub struct CreateWikiPageRequest {
    /// Opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    pub workspace_id: String,
    /// Target normalized virtual path (e.g., `"/Engineering/Runbook.md"`).
    pub virtual_path: String,
    /// Initial UTF-8 Markdown content wrapped in zeroizing [`SecretText`].
    #[serde(default = "default_empty_secret_text")]
    pub initial_content: SecretText,
    /// Optional local device keystore passphrase wrapped in zeroizing [`SecretText`].
    /// When omitted, uses the active session's RAM-only unlocked vault or fails closed with
    /// [`DesktopError::VaultLocked`].
    #[serde(default)]
    pub passphrase: Option<SecretText>,
    /// Optional explicit enrolled device identifier override.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional expected active authenticated session ID for continuity verification.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Optional cipher suite override (`"aes-256-gcm"` or `"chacha20-poly1305"`).
    #[serde(default)]
    pub cipher_suite: Option<String>,
    /// Opt out of team-pool `WKEK -> DEK` wrapping and use direct per-device X25519 envelopes.
    #[serde(default)]
    pub restricted: bool,
    /// Optional explicit collaborator user IDs to wrap initial envelopes for (implies restricted mode).
    #[serde(default)]
    pub additional_recipient_users: Vec<String>,
}

impl fmt::Debug for CreateWikiPageRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateWikiPageRequest")
            .field("workspace_id", &self.workspace_id)
            .field("virtual_path", &"[REDACTED]")
            .field("initial_content", &"[REDACTED]")
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("device_id", &self.device_id)
            .field("expected_session_id", &self.expected_session_id)
            .field("cipher_suite", &self.cipher_suite)
            .field("restricted", &self.restricted)
            .field(
                "additional_recipient_users_count",
                &self.additional_recipient_users.len(),
            )
            .finish()
    }
}

/// Request payload for `wiki_create_subpage` (`Deserialize` ONLY — NEVER `Serialize`).
///
/// Supports BOTH:
/// 1. Creating a subpage directly inside a folder (`"/"`, `"/Docs"`) or existing folder landing
///    page (`"/Docs/Readme.md"`, `"/Docs/README.md"`, `"/Docs/index.md"`).
/// 2. Atomically promoting a leaf page (`"/Docs/Guide.md"`) into `"/Docs/Guide/Readme.md"`
///    (preserving its `resource_id`, `DEK`, `key_version`, and wrapping mode while staging
///    updated encrypted `DocumentMetadata` under a fresh opaque blob via `IfNotExists` +
///    atomic `POST .../commitment` CAS) and creating `"/Docs/Guide/<Subpage>.md"` in ONE
///    atomic `WorkspaceManifest` revision.
#[derive(Deserialize)]
pub struct CreateWikiSubpageRequest {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Parent virtual path: `"/"`, `"/Folder"`, `"/Folder/Readme.md"`, or leaf `"/Folder/Guide.md"`.
    pub parent_virtual_path: String,
    /// Title or filename for the new child page (e.g., `"Onboarding"` -> `"Onboarding.md"`).
    pub subpage_title: String,
    /// Initial UTF-8 Markdown content wrapped in zeroizing [`SecretText`].
    #[serde(default = "default_empty_secret_text")]
    pub initial_content: SecretText,
    /// Optional local device keystore passphrase wrapped in zeroizing [`SecretText`].
    /// When omitted, uses the active session's RAM-only unlocked vault or fails closed with
    /// [`DesktopError::VaultLocked`].
    #[serde(default)]
    pub passphrase: Option<SecretText>,
    /// Optional explicit enrolled device identifier override.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional expected active authenticated session ID for continuity verification.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Optional cipher suite override.
    #[serde(default)]
    pub cipher_suite: Option<String>,
    /// Opt out of team-pool `WKEK -> DEK` wrapping and use direct per-device X25519 envelopes.
    #[serde(default)]
    pub restricted: bool,
    /// Optional explicit collaborator user IDs to wrap initial envelopes for (implies restricted mode).
    #[serde(default)]
    pub additional_recipient_users: Vec<String>,
}

impl fmt::Debug for CreateWikiSubpageRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateWikiSubpageRequest")
            .field("workspace_id", &self.workspace_id)
            .field("parent_virtual_path", &"[REDACTED]")
            .field("subpage_title", &"[REDACTED]")
            .field("initial_content", &"[REDACTED]")
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("device_id", &self.device_id)
            .field("expected_session_id", &self.expected_session_id)
            .field("cipher_suite", &self.cipher_suite)
            .field("restricted", &self.restricted)
            .field(
                "additional_recipient_users_count",
                &self.additional_recipient_users.len(),
            )
            .finish()
    }
}

/// Non-secret response DTO returned by `wiki_create_page` and `wiki_create_subpage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateWikiPageResponseDto {
    pub workspace_id: String,
    pub resource_id: String,
    pub virtual_path: String,
    pub opaque_blob_id: String,
    pub manifest_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_resource_id: Option<String>,
    #[serde(default)]
    pub closed_stale_sessions: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_wrapping_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wk_version: Option<u32>,
}

/// Request payload for `wiki_parse_active_document`.
#[derive(Debug, Clone, Deserialize)]
pub struct ParseActiveWikiDocumentRequest {
    pub document_session_id: Uuid,
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

fn manifest_has_case_insensitive_path(manifest: &WorkspaceManifest, target: &str) -> bool {
    manifest
        .entries
        .keys()
        .any(|existing| existing.eq_ignore_ascii_case(target))
        || manifest
            .folders
            .iter()
            .any(|folder| folder.eq_ignore_ascii_case(target))
}

fn manifest_has_file_prefix_collision(manifest: &WorkspaceManifest, target_path: &str) -> bool {
    // Reject creating `/A/B.md` if `/A` already exists as a file, creating `/A.md`
    // if `/A.md/Sub.md` or explicit folder `/A.md` exists, or creating under a
    // case-mismatched explicit folder ancestor.
    let target_lower = target_path.to_ascii_lowercase();
    let target_prefix = format!("{target_lower}/");
    for existing in manifest.entries.keys() {
        let ex_lower = existing.to_ascii_lowercase();
        if ex_lower.starts_with(&target_prefix) {
            return true;
        }
        let ex_prefix = format!("{ex_lower}/");
        if target_lower.starts_with(&ex_prefix) {
            return true;
        }
        // Reject creating a page under a case-mismatched implicit ancestor folder
        // (e.g. `/implicitonly/NewPage.md` when legacy `/ImplicitOnly/seed.md` exists).
        let mut cursor = existing.as_str();
        while let Some(idx) = cursor.rfind('/') {
            if idx == 0 {
                break;
            }
            cursor = &cursor[..idx];
            let cur_prefix = format!("{}/", cursor.to_ascii_lowercase());
            if target_lower.starts_with(&cur_prefix)
                && !target_path.starts_with(&format!("{cursor}/"))
            {
                return true;
            }
        }
    }
    for folder in &manifest.folders {
        let folder_lower = folder.to_ascii_lowercase();
        if folder_lower == target_lower || folder_lower.starts_with(&target_prefix) {
            return true;
        }
        let mut cursor = folder.as_str();
        while !cursor.is_empty() {
            let cur_lower = cursor.to_ascii_lowercase();
            let cur_prefix = format!("{cur_lower}/");
            if target_lower.starts_with(&cur_prefix)
                && !target_path.starts_with(&format!("{cursor}/"))
            {
                return true;
            }
            match cursor.rfind('/') {
                Some(idx) if idx > 0 => cursor = &cursor[..idx],
                _ => break,
            }
        }
    }
    false
}

pub async fn wiki_create_page_inner(
    state: &DesktopAppState,
    request: CreateWikiPageRequest,
) -> Result<CreateWikiPageResponseDto, DesktopError> {
    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());
    let content_handle = op_registry.register_secret(request.initial_content);

    // 1. Validate wiki-specific path & UTF-8 / NUL constraints fail-closed before touching
    //    keys, network, or storage.
    let virtual_path = validate_and_normalize_wiki_path(&request.virtual_path)?;
    let plaintext = content_handle.with_lock(|c| {
        let bytes = c.expose_secret().as_bytes();
        if bytes.len() > DEFAULT_MAX_EDITOR_DOCUMENT_BYTES {
            return Err(DesktopError::InvalidInput(format!(
                "initial markdown content exceeds maximum size of {DEFAULT_MAX_EDITOR_DOCUMENT_BYTES} bytes"
            )));
        }
        if bytes.contains(&0) {
            return Err(DesktopError::InvalidInput(
                "markdown content cannot contain NUL bytes".to_owned(),
            ));
        }
        let mut owned = Zeroizing::new(bytes.to_vec());
        let buf = veil_crypto::SecretBuffer::from_vec(
            std::mem::take(&mut *owned),
            MemoryLockPolicy::NoLock,
        )?;
        Ok::<veil_crypto::SecretBuffer, DesktopError>(buf)
    })?;
    content_handle.purge_now();

    let original_filename = virtual_path
        .rsplit('/')
        .next()
        .unwrap_or("Page.md")
        .to_owned();

    // 2. Execute the shared zero-knowledge document creation pipeline.
    let mut prepared = Box::pin(
        crate::document_create::PreparedWorkspaceCreateSession::prepare(
            state,
            crate::document_create::WorkspaceCreateSessionParams {
                workspace_id: request.workspace_id,
                passphrase: request.passphrase,
                device_id: request.device_id,
                expected_session_id: request.expected_session_id,
                cipher_suite: request.cipher_suite,
                restricted: request.restricted,
                additional_recipient_users: request.additional_recipient_users,
            },
        ),
    )
    .await?;

    let record = Box::pin(prepared.create_document(
        state,
        crate::document_create::CreateDocumentInput {
            virtual_path,
            filename: original_filename,
            mime_type: "text/markdown".to_owned(),
            plaintext,
            max_plaintext_bytes: DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            conflict_message:
                "a wiki page or conflicting path already exists at the target location",
        },
    ))
    .await?;
    prepared.purge_now();

    tracing::info!(
        workspace_id = %record.workspace_id,
        resource_id = %record.resource_id,
        opaque_blob_id = %record.opaque_blob_id,
        manifest_revision = record.manifest_revision,
        key_wrapping_mode = %record.key_wrapping_mode,
        wk_version = ?record.wk_version,
        "created encrypted Collectives wiki page"
    );

    Ok(CreateWikiPageResponseDto {
        workspace_id: record.workspace_id,
        resource_id: record.resource_id,
        virtual_path: record.virtual_path,
        opaque_blob_id: record.opaque_blob_id,
        manifest_revision: record.manifest_revision,
        promoted_from: None,
        promoted_to: None,
        promoted_resource_id: None,
        closed_stale_sessions: 0,
        key_wrapping_mode: Some(record.key_wrapping_mode),
        wk_version: record.wk_version,
    })
}

fn normalize_parent_folder_or_file(raw_parent: &str) -> Result<String, DesktopError> {
    let trimmed = raw_parent.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Ok("/".to_owned());
    }
    let decoded = decode_percent_strict_bounded(trimmed).map_err(DesktopError::InvalidInput)?;
    if decoded.split('/').any(|seg| {
        let s = seg.trim();
        s == "." || s == ".." || s.starts_with('.') || s.contains(':')
    }) {
        return Err(DesktopError::InvalidInput(
            "parent wiki path cannot contain traversal, leading-dot, or colon segments".to_owned(),
        ));
    }
    if !trimmed.starts_with('/') {
        return Err(DesktopError::InvalidInput(
            "parent wiki path must start with `/`".to_owned(),
        ));
    }
    let clean = trimmed.trim_end_matches('/');
    let Some(rest) = clean.strip_prefix('/') else {
        return Err(DesktopError::InvalidInput(
            "parent wiki path cannot contain empty slash-only segments".to_owned(),
        ));
    };
    let segments: Vec<&str> = rest.split('/').collect();
    if segments.is_empty() || segments.len() > MAX_TREE_DEPTH + 1 {
        return Err(DesktopError::InvalidInput(format!(
            "parent wiki path depth must be <= {}",
            MAX_TREE_DEPTH + 1
        )));
    }
    let mut out = String::new();
    for seg in segments {
        let s = seg.trim();
        if s.is_empty() || s == "." || s == ".." || s.starts_with('.') || s.contains(':') {
            return Err(DesktopError::InvalidInput(format!(
                "invalid parent wiki path segment `{seg}`"
            )));
        }
        out.push('/');
        out.push_str(s);
    }
    Ok(out)
}

/// Returns `true` iff `normalized_virtual_path` is the *winning* Collectives folder landing page
/// in its folder according to the exact precedence rules of `build_wiki_tree` (`Readme.md` >
/// `README.md` > case-insensitive `readme.*` > `index.*`, tie-broken deterministically by
/// `cmp_wiki_name(leaf)` then lexicographical virtual path). Demoted candidates such as
/// `/Precedence/index.md` coexisting with `/Precedence/Readme.md` (or root `/index.md` alongside
/// `/Readme.md`) return `false` so they are treated as regular leaf pages requiring promotion.
fn is_winning_folder_landing_in_manifest(
    manifest: &WorkspaceManifest,
    normalized_virtual_path: &str,
) -> bool {
    let leaf = normalized_virtual_path
        .rsplit('/')
        .next()
        .unwrap_or(normalized_virtual_path);
    if landing_page_priority(leaf).is_none() {
        return false;
    }
    let target_folder_segments = split_bounded_folder_segments(normalized_virtual_path);

    let mut winner: Option<(u8, &str, &str)> = None;
    for entry_path in manifest.entries.keys() {
        if !is_markdown_virtual_path(entry_path) {
            continue;
        }
        if split_bounded_folder_segments(entry_path) != target_folder_segments {
            continue;
        }
        let entry_leaf = entry_path.rsplit('/').next().unwrap_or(entry_path);
        let Some(prio) = landing_page_priority(entry_leaf) else {
            continue;
        };
        let is_better = match winner {
            None => true,
            Some((w_prio, w_leaf, w_path)) => prio
                .cmp(&w_prio)
                .then_with(|| cmp_wiki_name(entry_leaf, w_leaf))
                .then_with(|| entry_path.as_str().cmp(w_path))
                .is_lt(),
        };
        if is_better {
            winner = Some((prio, entry_leaf, entry_path.as_str()));
        }
    }

    winner.is_some_and(|(_, _, w_path)| w_path == normalized_virtual_path)
}

enum SubpagePlan {
    DirectInFolder {
        subpage_path: String,
    },
    PromoteLeaf {
        leaf_path: String,
        parent_blob_name: OpaqueBlobName,
        parent_resource_id: ResourceId,
        promoted_readme_path: String,
        subpage_path: String,
    },
}

#[allow(clippy::too_many_lines)]
pub async fn wiki_create_subpage_inner(
    state: &DesktopAppState,
    request: CreateWikiSubpageRequest,
) -> Result<CreateWikiPageResponseDto, DesktopError> {
    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());

    let passphrase_handle = request.passphrase.map(|pw| op_registry.register_secret(pw));
    let content_handle = op_registry.register_secret(request.initial_content);

    let normalized_parent = normalize_parent_folder_or_file(&request.parent_virtual_path)?;
    let subpage_filename = sanitize_subpage_segment(&request.subpage_title)?;
    let core_ws_id = WorkspaceId::new(&request.workspace_id)?;
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let crypto_ws_id = core_ws_id.to_crypto_id()?;
    let cipher_suite = parse_optional_cipher_suite(request.cipher_suite.as_deref())?
        .unwrap_or(CipherSuite::Aes256Gcm);

    let initial_len = content_handle.with_lock(|c| {
        let bytes = c.expose_secret().as_bytes();
        if bytes.len() > DEFAULT_MAX_EDITOR_DOCUMENT_BYTES {
            return Err(DesktopError::InvalidInput(format!(
                "initial markdown content exceeds maximum size of {DEFAULT_MAX_EDITOR_DOCUMENT_BYTES} bytes"
            )));
        }
        if bytes.contains(&0) {
            return Err(DesktopError::InvalidInput(
                "markdown content cannot contain NUL bytes".to_owned(),
            ));
        }
        Ok::<usize, DesktopError>(bytes.len())
    })?;

    let initial_display_guard = state.current_display_protection_manager_and_epoch()?;
    let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
        state.clone_non_expired_authenticated_session(request.expected_session_id, &op_registry)?;

    // Acquire unlocked device keypair (retained briefly for unwrapping parent DEK if promoting
    // a leaf page, then immediately released if ephemeral before any blob commit!).
    let (device_id, resolved_keypair) = state.resolve_and_unlock_device_keypair(
        &session_handle,
        active_session_id,
        request.device_id.as_deref(),
        passphrase_handle.as_ref(),
        &op_registry,
    )?;
    if let Some(pw_handle) = passphrase_handle {
        pw_handle.purge_now();
    }
    let dpop_api = state.api_client_for_keypair(&device_id, resolved_keypair.handle());

    state.verify_workspace_mutation_continuity(
        active_session_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard.as_ref(),
    )?;
    if resolved_keypair.handle().is_purged() {
        return Err(DesktopError::SessionLocked(
            "desktop session locked while creating wiki subpage".to_owned(),
        ));
    }
    let backend_res = state.resolve_mounted_storage_backend(&core_ws_id).await;
    state.verify_workspace_mutation_continuity(
        active_session_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard.as_ref(),
    )?;
    let backend = backend_res?;

    let Some(mut mctx) = unlock_manifest_with_mode(
        state,
        &op_registry,
        &session_handle,
        &core_ws_id,
        &storage_ws_id,
        &device_id,
        resolved_keypair.handle(),
        Some(backend.as_ref()),
        Some(CapabilityAccessMode::Editable),
        EpochVerificationMode::ActiveWrite { require_pq: false },
        || {
            state.verify_workspace_mutation_continuity(
                active_session_id,
                initial_switch_epoch,
                initial_display_purge_epoch,
                initial_display_guard.as_ref(),
            )
        },
    )
    .await?
    else {
        resolved_keypair.release_if_ephemeral();
        return Err(DesktopError::Config(
            "workspace manifest not initialized on server".to_owned(),
        ));
    };

    state.verify_workspace_mutation_continuity(
        active_session_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard.as_ref(),
    )?;

    // Inspect commitment-verified decrypted manifest synchronously inside `extract_sync`
    // (decrypted `WorkspaceManifest` is purged strictly BEFORE pin persistence `.await`) to
    // decide Branch 1 (folder / existing landing page) vs Branch 2 (atomic leaf promotion
    // `Guide.md` -> `Guide/Readme.md` + `Guide/Subpage.md`).
    let plan = read_verified_decrypted_manifest_snapshot_desktop(
        state,
        &dpop_api,
        &session_handle,
        backend.as_ref(),
        &op_registry,
        &crypto_ws_id,
        &mctx,
        resolved_keypair.handle(),
        || {
            state.verify_workspace_mutation_continuity(
                active_session_id,
                initial_switch_epoch,
                initial_display_purge_epoch,
                initial_display_guard.as_ref(),
            )
        },
        |manifest| {
            if normalized_parent == "/" {
                let subpage_path =
                    validate_and_normalize_wiki_path(&format!("/{subpage_filename}"))?;
                if manifest_has_case_insensitive_path(manifest, &subpage_path)
                    || manifest_has_file_prefix_collision(manifest, &subpage_path)
                {
                    return Err(DesktopError::Conflict(
                        "target wiki page already exists".to_owned(),
                    ));
                }
                return Ok(SubpagePlan::DirectInFolder { subpage_path });
            }

            let parent_leaf = normalized_parent
                .rsplit('/')
                .next()
                .unwrap_or(&normalized_parent);
            let parent_is_existing_entry = manifest.entries.get(&normalized_parent).cloned();

            if let Some(parent_blob_name) = parent_is_existing_entry {
                if !is_markdown_virtual_path(&normalized_parent) {
                    return Err(DesktopError::InvalidInput(
                        "cannot create a wiki subpage under a non-Markdown file".to_owned(),
                    ));
                }
                // If parent is ALREADY the *winning* folder landing page (`Readme.md` / `README.md` /
                // sole `index.md`), create directly inside its folder without double-nesting.
                // Demoted landing candidates (e.g., `/Precedence/index.md` alongside
                // `/Precedence/Readme.md`, or root `/index.md` alongside `/Readme.md`) fall through
                // to Branch 2 leaf promotion, matching TS `computeNewSubpagePlan`.
                if is_winning_folder_landing_in_manifest(manifest, &normalized_parent) {
                    let parent_dir = normalized_parent
                        .rsplit_once('/')
                        .map_or("", |(d, _)| if d.is_empty() { "" } else { d });
                    let subpage_path = validate_and_normalize_wiki_path(&format!(
                        "{parent_dir}/{subpage_filename}"
                    ))?;
                    if manifest_has_case_insensitive_path(manifest, &subpage_path)
                        || manifest_has_file_prefix_collision(manifest, &subpage_path)
                    {
                        return Err(DesktopError::Conflict(
                            "target wiki subpage already exists".to_owned(),
                        ));
                    }
                    return Ok(SubpagePlan::DirectInFolder { subpage_path });
                }

                // Branch 2: Atomic leaf promotion `Guide.md` -> `Guide/Readme.md` + `Guide/<subpage>`.
                let parent_res_str = manifest
                    .custom_attributes
                    .get(&manifest_resource_attr_key(&normalized_parent))
                    .ok_or_else(|| {
                        DesktopError::Config(
                            "parent wiki page is missing its resource_id binding in workspace manifest"
                                .to_owned(),
                        )
                    })?;
                let parent_resource_id = ResourceId::new(parent_res_str)?;
                let parent_dir_prefix = normalized_parent.rsplit_once('/').map_or("", |(d, _)| d);
                let stem = strip_markdown_extension(parent_leaf);
                let promoted_folder = format!("{parent_dir_prefix}/{stem}");
                let promoted_readme_path =
                    validate_and_normalize_wiki_path(&format!("{promoted_folder}/Readme.md"))?;
                let subpage_path = validate_and_normalize_wiki_path(&format!(
                    "{promoted_folder}/{subpage_filename}"
                ))?;

                if promoted_readme_path.eq_ignore_ascii_case(&subpage_path) {
                    return Err(DesktopError::InvalidInput(
                        "subpage title cannot collide with promoted folder landing page `Readme.md`"
                            .to_owned(),
                    ));
                }
                if manifest_has_case_insensitive_path(manifest, &promoted_readme_path)
                    || manifest_has_file_prefix_collision(manifest, &promoted_readme_path)
                    || manifest_has_case_insensitive_path(manifest, &subpage_path)
                    || manifest_has_file_prefix_collision(manifest, &subpage_path)
                {
                    return Err(DesktopError::Conflict(
                        "promoted folder landing page or target subpage already exists".to_owned(),
                    ));
                }

                Ok(SubpagePlan::PromoteLeaf {
                    leaf_path: normalized_parent.clone(),
                    parent_blob_name,
                    parent_resource_id,
                    promoted_readme_path,
                    subpage_path,
                })
            } else {
                // Virtual folder path (e.g., `/Engineering`): create `/Engineering/<subpage>`.
                let subpage_path = validate_and_normalize_wiki_path(&format!(
                    "{normalized_parent}/{subpage_filename}"
                ))?;
                if manifest_has_case_insensitive_path(manifest, &subpage_path)
                    || manifest_has_file_prefix_collision(manifest, &subpage_path)
                {
                    return Err(DesktopError::Conflict(
                        "target wiki subpage or conflicting path already exists".to_owned(),
                    ));
                }
                Ok(SubpagePlan::DirectInFolder { subpage_path })
            }
        },
    )
    .await?;

    match plan {
        SubpagePlan::DirectInFolder { subpage_path } => {
            // Default to O(1) team-pool `WKEK -> DEK` wrapping unless `restricted: true`
            // or explicit collaborators were requested.
            let use_restricted =
                request.restricted || !request.additional_recipient_users.is_empty();
            let (recipients, surviving_collaborators, _effective_require_pq) = if use_restricted {
                let empty_tracked = BTreeSet::new();
                collect_target_device_pubkeys_with_guard(
                    state,
                    &dpop_api,
                    &session_handle,
                    &core_ws_id,
                    None,
                    &device_id,
                    &request.additional_recipient_users,
                    &empty_tracked,
                    mctx.verified_authority.as_ref(),
                    mctx.strict_pq_posture,
                    || {
                        state.verify_workspace_mutation_continuity(
                            active_session_id,
                            initial_switch_epoch,
                            initial_display_purge_epoch,
                            initial_display_guard.as_ref(),
                        )
                    },
                )
                .await?
            } else {
                (Vec::new(), BTreeSet::new(), mctx.strict_pq_posture)
            };

            let resource_id = ResourceId::new(format!("res_{}", Uuid::new_v4()))?;
            let blob_name = OpaqueBlobName::random();
            let blob_id = BlobId::new(blob_name.as_str())?;
            let blob_addr = BlobAddress::new(storage_ws_id, blob_id);
            let dek_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
            let dek_key = PayloadKey::from_secret_buffer(dek_buf.try_clone()?)?;
            let dek_buf_handle = op_registry.register_secret(dek_buf);
            let dek_key_handle = op_registry.register_secret(dek_key);

            let now = state.now();
            let original_filename = subpage_path
                .rsplit('/')
                .next()
                .unwrap_or("Subpage.md")
                .to_owned();
            let mut doc_meta = DocumentMetadata::new(
                original_filename,
                subpage_path.clone(),
                "text/markdown".to_owned(),
                1,
                now,
                now,
            )?;
            doc_meta.plaintext_size = Some(u64::try_from(initial_len).unwrap_or(u64::MAX));
            let meta_handle = op_registry.register_secret(doc_meta);

            let mut ciphertext = Vec::new();
            content_handle.with_lock(|pt| {
                meta_handle.with_lock(|meta| {
                    dek_key_handle.with_lock(|key| {
                        seal_blob_stream(
                            &crypto_ws_id,
                            &blob_name,
                            meta,
                            cipher_suite,
                            key,
                            resource_id.as_str().as_bytes(),
                            DEFAULT_CHUNK_SIZE,
                            Cursor::new(pt.expose_secret().as_bytes()),
                            &mut ciphertext,
                        )
                    })
                })
            })?;
            let blob_sha256 = sha256_bytes(&ciphertext);
            content_handle.purge_now();
            meta_handle.purge_now();
            dek_key_handle.purge_now();

            let (wrapped_envelopes, workspace_wrapped_dek, key_wrapping_mode, wrapped_wk_version) =
                if use_restricted {
                    let mut envelopes = Vec::with_capacity(recipients.len());
                    for (uid, dev_id, pk) in &recipients {
                        let env = dek_buf_handle.with_lock(|dek| {
                            wrap_file_dek_for_server(
                                dek,
                                core_ws_id.as_str(),
                                resource_id.as_str(),
                                uid,
                                dev_id,
                                cipher_suite,
                                1,
                                pk,
                                mctx.strict_pq_posture,
                            )
                        })?;
                        envelopes.push(env);
                    }
                    (
                        envelopes,
                        None,
                        "restricted_device_envelopes".to_owned(),
                        None,
                    )
                } else {
                    let wwd = mctx.with_ephemeral_wkek_buf(
                        resolved_keypair.handle(),
                        &op_registry,
                        state.keystore_memory_lock_policy(),
                        |wkek| {
                            dek_buf_handle.with_lock(|dek| {
                                wrap_dek_with_workspace_key_for_server(
                                    dek,
                                    wkek,
                                    core_ws_id.as_str(),
                                    resource_id.as_str(),
                                    mctx.manifest_cipher,
                                    cipher_suite,
                                    mctx.wk_version,
                                    1,
                                )
                                .map_err(DesktopError::from)
                            })
                        },
                    )?;
                    (
                        Vec::new(),
                        Some(wwd),
                        "workspace_wrapped".to_owned(),
                        Some(mctx.wk_version),
                    )
                };
            dek_buf_handle.purge_now();
            scrub_stack_frame();

            let (_, caller_coords) = resolve_caller_commitment_signer_coords_desktop(
                state,
                &dpop_api,
                &session_handle,
                &core_ws_id,
                &device_id,
                resolved_keypair.handle(),
                mctx.verified_authority.as_ref(),
                false,
                now,
                || {
                    state.verify_workspace_mutation_continuity(
                        active_session_id,
                        initial_switch_epoch,
                        initial_display_purge_epoch,
                        initial_display_guard.as_ref(),
                    )
                },
            )
            .await?;
            let create_blob_commitment: Option<(
                BlobFreshnessCommitmentInputDto,
                SignedBlobFreshnessCommitment,
                ResourceCommitmentPinV2,
            )> = if let Some(coords) = caller_coords {
                let caller_user_id = session_handle.with_lock(|s| s.user_id.clone());
                let signed = build_signed_blob_commitment(
                    resolved_keypair.handle(),
                    &core_ws_id,
                    &resource_id,
                    1,
                    1,
                    blob_name.as_str(),
                    blob_sha256,
                    [0u8; 32],
                    &caller_user_id,
                    &device_id,
                    coords,
                )
                .map_err(DesktopError::from)?;
                let dto = BlobFreshnessCommitmentInputDto::from_signed(&signed, None);
                let pin = ResourceCommitmentPinV2 {
                    highest_revision: 1,
                    last_blob_sha256_hex: hex::encode(blob_sha256),
                    last_commitment_authority_seq: Some(signed.authority_seq),
                    last_key_version: Some(1),
                };
                Some((dto, signed, pin))
            } else {
                None
            };

            state.verify_workspace_mutation_continuity(
                active_session_id,
                initial_switch_epoch,
                initial_display_purge_epoch,
                initial_display_guard.as_ref(),
            )?;
            let committed_meta = backend
                .put_blob_atomic(
                    &blob_addr,
                    BlobStream::from_bytes(ciphertext),
                    WriteCondition::IfNotExists,
                )
                .await?;

            if let Err(err) = state.verify_workspace_mutation_continuity(
                active_session_id,
                initial_switch_epoch,
                initial_display_purge_epoch,
                initial_display_guard.as_ref(),
            ) {
                resolved_keypair.release_if_ephemeral();
                rollback_uncommitted_blob(
                    backend.as_ref(),
                    &blob_addr,
                    &committed_meta.version,
                    Some(&mctx),
                )
                .await;
                return Err(err);
            }

            let create_env_res = {
                let mut session_snapshot = session_handle.with_lock(|s| s.clone());
                let res = if let Some(ref wwd) = workspace_wrapped_dek {
                    dpop_api
                        .create_workspace_wrapped_resource_with_blob_commitment(
                            &session_snapshot.access_token,
                            session_snapshot.step_up_token.as_ref(),
                            &core_ws_id,
                            &resource_id,
                            blob_name.as_str(),
                            1,
                            &[],
                            &device_id,
                            wwd,
                            create_blob_commitment.as_ref().map(|(dto, _, _)| dto),
                        )
                        .await
                } else {
                    dpop_api
                        .create_resource_envelopes_with_blob_commitment(
                            &session_snapshot.access_token,
                            session_snapshot.step_up_token.as_ref(),
                            &core_ws_id,
                            &resource_id,
                            blob_name.as_str(),
                            1,
                            &[],
                            &device_id,
                            &wrapped_envelopes,
                            None,
                            create_blob_commitment.as_ref().map(|(dto, _, _)| dto),
                        )
                        .await
                };
                session_snapshot.purge();
                res
            };
            let created_resp = match create_env_res {
                Ok(resp) => resp,
                Err(err) => {
                    resolved_keypair.release_if_ephemeral();
                    if err.is_definitive_server_rejection() {
                        rollback_uncommitted_blob(
                            backend.as_ref(),
                            &blob_addr,
                            &committed_meta.version,
                            Some(&mctx),
                        )
                        .await;
                    } else {
                        mctx.purge_now();
                        tracing::warn!(
                            workspace_id = %core_ws_id,
                            resource_id = %resource_id,
                            opaque_blob_id = %blob_name,
                            "preserving staged wiki subpage blob after ambiguous server registration outcome"
                        );
                    }
                    return Err(map_dpop_missing_to_vault_locked(err));
                }
            };
            if let Err(err) = verify_create_resource_envelopes_response(
                &core_ws_id,
                &resource_id,
                &created_resp,
                blob_name.as_str(),
                1,
                1,
                &blob_sha256,
                create_blob_commitment.as_ref().map(|(_, s, _)| s),
            ) {
                resolved_keypair.release_if_ephemeral();
                mctx.purge_now();
                session_handle.purge_now();
                return Err(DesktopError::from(err));
            }

            if let Some((_, _, subpage_pin)) = create_blob_commitment
                && let Err(persist_err) = persist_resource_commitment_pin_blocking(
                    state.session_store(),
                    &core_ws_id,
                    resource_id.as_str(),
                    subpage_pin,
                    None,
                    now,
                )
                .await
            {
                tracing::warn!(
                    workspace_id = %core_ws_id,
                    resource_id = %resource_id,
                    error = %persist_err,
                    "post-commit subpage commitment pin persistence failed"
                );
            }

            let manifest_rev_res = update_workspace_manifest_with_retry(
                state,
                &dpop_api,
                &session_handle,
                backend.as_ref(),
                &op_registry,
                &crypto_ws_id,
                &mut mctx,
                resolved_keypair.handle(),
                state.keystore_memory_lock_policy(),
                now,
                || {
                    state.verify_workspace_mutation_continuity(
                        active_session_id,
                        initial_switch_epoch,
                        initial_display_purge_epoch,
                        initial_display_guard.as_ref(),
                    )
                },
                |manifest| {
                    if manifest_has_case_insensitive_path(manifest, &subpage_path)
                        || manifest_has_file_prefix_collision(manifest, &subpage_path)
                    {
                        return Err(DesktopError::Conflict(
                            "target wiki subpage already exists".to_owned(),
                        ));
                    }
                    manifest.record_entry(&subpage_path, blob_name.clone())?;
                    manifest.custom_attributes.insert(
                        manifest_resource_attr_key(&subpage_path),
                        resource_id.as_str().to_owned(),
                    );
                    if use_restricted && !surviving_collaborators.is_empty() {
                        set_manifest_shares(
                            manifest,
                            resource_id.as_str(),
                            &surviving_collaborators,
                        );
                    }
                    Ok(())
                },
            )
            .await;
            resolved_keypair.release_if_ephemeral();
            mctx.purge_now();
            session_handle.purge_now();

            // Server registration ALREADY succeeded; NEVER delete `blob_addr` on manifest failure.
            let manifest_revision = match manifest_rev_res {
                Ok(rev) => rev,
                Err(err) => {
                    tracing::warn!(
                        workspace_id = %core_ws_id,
                        resource_id = %resource_id,
                        opaque_blob_id = %blob_name,
                        error = %err,
                        "workspace manifest update failed after subpage server registration; preserving registered blob"
                    );
                    return Err(err);
                }
            };

            Ok(CreateWikiPageResponseDto {
                workspace_id: core_ws_id.as_str().to_owned(),
                resource_id: resource_id.as_str().to_owned(),
                virtual_path: subpage_path,
                opaque_blob_id: blob_name.as_str().to_owned(),
                manifest_revision,
                promoted_from: None,
                promoted_to: None,
                promoted_resource_id: None,
                closed_stale_sessions: 0,
                key_wrapping_mode: Some(key_wrapping_mode),
                wk_version: wrapped_wk_version,
            })
        }

        SubpagePlan::PromoteLeaf {
            leaf_path,
            parent_blob_name,
            parent_resource_id,
            promoted_readme_path,
            subpage_path,
        } => {
            // Step A: Verify `Editable` capability on parent leaf resource and unwrap parent DEK
            // in dual mode (supporting both team-pool `workspace_wrapped_dek` with historical
            // WKEK chain resolution AND restricted per-device `FileKeyEnvelope`).
            state.verify_workspace_mutation_continuity(
                active_session_id,
                initial_switch_epoch,
                initial_display_purge_epoch,
                initial_display_guard.as_ref(),
            )?;
            let parent_retrieve_res = {
                let mut session_snapshot = session_handle.with_lock(|s| s.clone());
                let res = ephemeral_retrieve_verified(
                    &dpop_api,
                    state.session_store(),
                    &session_snapshot,
                    state.pinned_capability_key_fingerprint(),
                    &core_ws_id,
                    &parent_resource_id,
                    &device_id,
                    Some(CapabilityAccessMode::Editable),
                    state.now(),
                )
                .await;
                session_snapshot.purge();
                res
            };
            state.verify_workspace_mutation_continuity(
                active_session_id,
                initial_switch_epoch,
                initial_display_purge_epoch,
                initial_display_guard.as_ref(),
            )?;
            let parent_retrieved = parent_retrieve_res?;
            if parent_retrieved.capability_claim.claims.access_mode
                != CapabilityAccessMode::Editable
            {
                mctx.purge_now();
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::CapabilityDenied(
                    "parent wiki page is view-only; editable capability required to promote"
                        .to_owned(),
                ));
            }
            // M-9: `parent_resource_id` was resolved strictly from `res:<leaf_path>` in the
            // verified decrypted manifest. If a previous promotion attempt committed Step E3 on
            // veil-server (advancing `current_blob_id`) before Step E4's manifest update failed
            // transiently, reconcile cleanly to `parent_retrieved.current_blob_id` (matching
            // `editor_io.rs`) so the retry downloads & verifies the live committed blob and
            // completes Step E4 without wedging the leaf page.
            let manifest_parent_blob_name = parent_blob_name;
            let parent_blob_name = OpaqueBlobName::parse(&parent_retrieved.current_blob_id)?;

            if resolved_keypair.handle().is_purged() {
                mctx.purge_now();
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while promoting wiki page".to_owned(),
                ));
            }

            // Step B1: Fetch encrypted parent blob BEFORE unwrapping parent DEK so ZERO plaintext
            // DEK or WKEK is live across any storage or network `.await`.
            let parent_blob_addr = BlobAddress::new(
                storage_ws_id.clone(),
                BlobId::new(parent_blob_name.as_str())?,
            );
            state.verify_workspace_mutation_continuity(
                active_session_id,
                initial_switch_epoch,
                initial_display_purge_epoch,
                initial_display_guard.as_ref(),
            )?;
            let parent_blob_res = backend.get_blob(&parent_blob_addr).await;
            state.verify_workspace_mutation_continuity(
                active_session_id,
                initial_switch_epoch,
                initial_display_purge_epoch,
                initial_display_guard.as_ref(),
            )?;
            let parent_blob_obj = parent_blob_res?;
            let parent_bytes_res = parent_blob_obj
                .into_bytes_bounded(crate::state::MAX_DOCUMENT_BLOB_BYTES)
                .await;
            state.verify_workspace_mutation_continuity(
                active_session_id,
                initial_switch_epoch,
                initial_display_purge_epoch,
                initial_display_guard.as_ref(),
            )?;
            let (parent_ct_bytes, parent_orig_blob_meta) = parent_bytes_res?;

            // Step B1.5: Verify fetched parent blob freshness commitment STRICTLY BEFORE
            // unwrapping parent DEK or calling `SealedBlob::open`!
            let (parent_verified_outcome, _) = verify_fetched_blob_commitment_desktop(
                state,
                &dpop_api,
                &session_handle,
                &core_ws_id,
                &parent_resource_id,
                &parent_ct_bytes,
                &parent_retrieved.current_blob_id,
                parent_orig_blob_meta.id.as_str(),
                &parent_retrieved,
                mctx.verified_authority.as_ref(),
                None,
                false,
                || {
                    state.verify_workspace_mutation_continuity(
                        active_session_id,
                        initial_switch_epoch,
                        initial_display_purge_epoch,
                        initial_display_guard.as_ref(),
                    )
                },
            )
            .await?;
            if let Some(parent_read_pin) = parent_verified_outcome.verified_commitment_pin.clone() {
                state.verify_workspace_mutation_continuity(
                    active_session_id,
                    initial_switch_epoch,
                    initial_display_purge_epoch,
                    initial_display_guard.as_ref(),
                )?;
                let persist_res = persist_resource_commitment_pin_blocking(
                    state.session_store(),
                    &core_ws_id,
                    parent_resource_id.as_str(),
                    parent_read_pin,
                    None,
                    state.now(),
                )
                .await;
                state.verify_workspace_mutation_continuity(
                    active_session_id,
                    initial_switch_epoch,
                    initial_display_purge_epoch,
                    initial_display_guard.as_ref(),
                )?;
                persist_res?;
            }
            let parent_expected_revision = parent_verified_outcome.expected_server_revision;
            let parent_expected_sha_hex =
                parent_expected_revision.map(|_| parent_verified_outcome.blob_sha256_hex.clone());
            let parent_prev_sha256: [u8; 32] = if parent_expected_revision.is_some() {
                sha256_bytes(&parent_ct_bytes)
            } else {
                [0u8; 32]
            };

            // Step B2: Unwrap parent DEK via desktop §3.2.3 Path A ActiveWrite verification gate.
            let desktop_parent_unwrapped =
                match Box::pin(crate::verification_adapter::unwrap_document_dek_desktop(
                    state,
                    &dpop_api,
                    &session_handle,
                    backend.as_ref(),
                    &op_registry,
                    &core_ws_id,
                    &parent_resource_id,
                    &device_id,
                    &parent_retrieved,
                    resolved_keypair.handle(),
                    EpochVerificationMode::ActiveWrite { require_pq: false },
                    state.keystore_memory_lock_policy(),
                    || {
                        state.verify_workspace_mutation_continuity(
                            active_session_id,
                            initial_switch_epoch,
                            initial_display_purge_epoch,
                            initial_display_guard.as_ref(),
                        )
                    },
                ))
                .await
                {
                    Ok(unwrapped) => {
                        state.verify_workspace_mutation_continuity(
                            active_session_id,
                            initial_switch_epoch,
                            initial_display_purge_epoch,
                            initial_display_guard.as_ref(),
                        )?;
                        unwrapped
                    }
                    Err(_err) if resolved_keypair.handle().is_purged() => {
                        mctx.purge_now();
                        return Err(DesktopError::SessionLocked(
                            "desktop session locked while promoting wiki page".to_owned(),
                        ));
                    }
                    Err(err) => {
                        state.verify_workspace_mutation_continuity(
                            active_session_id,
                            initial_switch_epoch,
                            initial_display_purge_epoch,
                            initial_display_guard.as_ref(),
                        )?;
                        return Err(err);
                    }
                };
            let deferred_parent_pin_updates = desktop_parent_unwrapped.deferred_pin_updates;
            let parent_unwrapped = desktop_parent_unwrapped.unwrapped;
            let parent_is_workspace_wrapped = parent_unwrapped.mode.is_workspace_wrapped();
            let parent_cipher = parent_unwrapped.cipher_suite;

            // Step B3 (100% synchronous, ZERO `.await`): Decrypt parent blob, seal promoted
            // metadata ciphertext under a fresh immutable `OpaqueBlobName::random()` (keeping
            // `parent_blob_addr` completely untouched on blind storage until Step E4 succeeds —
            // ZERO compensating in-place `IfMatch` rollback!), then IMMEDIATELY purge
            // `parent_dek_handle` & `parent_pt_handle`.
            let new_parent_blob_name = OpaqueBlobName::random();
            let new_parent_blob_addr = BlobAddress::new(
                storage_ws_id.clone(),
                BlobId::new(new_parent_blob_name.as_str())?,
            );
            let parent_dek = PayloadKey::from_secret_buffer(parent_unwrapped.dek)?;
            let parent_dek_handle = op_registry.register_secret(parent_dek);
            let sealed_parent = SealedBlob {
                workspace_id: crypto_ws_id.clone(),
                blob_name: parent_blob_name.clone(),
                bytes: parent_ct_bytes,
            };
            let now = state.now();
            let (promoted_parent_ct, promoted_meta_rev) = {
                let res: Result<(Vec<u8>, u64), DesktopError> = (|| {
                    let (parent_orig_meta, parent_plaintext) =
                        parent_dek_handle.with_lock(|key| {
                            sealed_parent.open(key, parent_resource_id.as_str().as_bytes())
                        })?;
                    let parent_pt_handle = op_registry.register_secret(parent_plaintext);

                    let parent_pt_len = parent_pt_handle.with_lock(|pt| {
                        pt.try_as_slice()
                            .map(|s| u64::try_from(s.len()).unwrap_or(u64::MAX))
                            .map_err(DesktopError::from)
                    })?;
                    let mut promoted_meta = parent_orig_meta;
                    "Readme.md".clone_into(&mut promoted_meta.original_filename);
                    promoted_meta.virtual_path.clone_from(&promoted_readme_path);
                    "text/markdown".clone_into(&mut promoted_meta.mime_hint);
                    promoted_meta.record_revision(
                        now.max(promoted_meta.modified_at)
                            .max(promoted_meta.created_at),
                        Some(parent_pt_len),
                    )?;
                    let meta_rev = promoted_meta.version;
                    let promoted_meta_handle = op_registry.register_secret(promoted_meta);

                    let mut promoted_ct = Vec::new();
                    let seal_res = parent_pt_handle.with_lock(|pt| {
                        let slice = pt.try_as_slice().map_err(DesktopError::from)?;
                        promoted_meta_handle.with_lock(|meta| {
                            parent_dek_handle.with_lock(|key| {
                                seal_blob_stream(
                                    &crypto_ws_id,
                                    &new_parent_blob_name,
                                    meta,
                                    parent_cipher,
                                    key,
                                    parent_resource_id.as_str().as_bytes(),
                                    DEFAULT_CHUNK_SIZE,
                                    Cursor::new(slice),
                                    &mut promoted_ct,
                                )
                            })
                        })?;
                        Ok::<(), DesktopError>(())
                    });
                    promoted_meta_handle.purge_now();
                    parent_pt_handle.purge_now();
                    seal_res?;
                    Ok((promoted_ct, meta_rev))
                })();
                parent_dek_handle.purge_now();
                scrub_stack_frame();
                res?
            };
            let promoted_parent_sha256 = sha256_bytes(&promoted_parent_ct);
            let parent_new_revision = parent_expected_revision
                .map_or_else(|| promoted_meta_rev.max(1), |r| r.saturating_add(1));

            if let Some((pin_updates, pin_now)) = deferred_parent_pin_updates {
                state.verify_workspace_mutation_continuity(
                    active_session_id,
                    initial_switch_epoch,
                    initial_display_purge_epoch,
                    initial_display_guard.as_ref(),
                )?;
                let persist_res =
                    crate::verification_adapter::persist_verified_epoch_pins_blocking(
                        state.session_store(),
                        &core_ws_id,
                        pin_updates,
                        true,
                        pin_now,
                    )
                    .await;
                state.verify_workspace_mutation_continuity(
                    active_session_id,
                    initial_switch_epoch,
                    initial_display_purge_epoch,
                    initial_display_guard.as_ref(),
                )?;
                persist_res?;
            }

            // Step C: Preserve restricted mode when promoting a restricted leaf page (never
            // leaking to general WKEK holders!), honoring server-authoritative
            // `parent_retrieved.active_recipient_user_ids`. When promoting a team-pool leaf
            // page (without `--restricted` / explicit collaborators), use O(1) WKEK->DEK wrapping!
            let subpage_restricted = !parent_is_workspace_wrapped
                || request.restricted
                || !request.additional_recipient_users.is_empty();

            let (subpage_recipients, surviving_collaborators, _effective_require_pq) =
                if subpage_restricted {
                    if !parent_is_workspace_wrapped
                        && parent_retrieved.active_recipient_user_ids.is_empty()
                    {
                        return Err(DesktopError::CapabilityDenied(
                            "cannot promote a restricted leaf page without server-authoritative recipient metadata (requires Admin/Owner permission on the restricted parent page to preserve all existing collaborators)"
                                .to_owned(),
                        ));
                    }
                    let mut tracked_collaborators: BTreeSet<String> = parent_retrieved
                        .active_recipient_user_ids
                        .iter()
                        .cloned()
                        .collect();
                    let caller_user_id = session_handle.with_lock(|s| s.user_id.clone());
                    tracked_collaborators.remove(&caller_user_id);

                    collect_target_device_pubkeys_with_guard(
                        state,
                        &dpop_api,
                        &session_handle,
                        &core_ws_id,
                        Some(&parent_resource_id),
                        &device_id,
                        &request.additional_recipient_users,
                        &tracked_collaborators,
                        mctx.verified_authority.as_ref(),
                        mctx.strict_pq_posture,
                        || {
                            state.verify_workspace_mutation_continuity(
                                active_session_id,
                                initial_switch_epoch,
                                initial_display_purge_epoch,
                                initial_display_guard.as_ref(),
                            )
                        },
                    )
                    .await?
                } else {
                    (Vec::new(), BTreeSet::new(), mctx.strict_pq_posture)
                };

            // Step D: Encrypt new subpage strictly in memory with fresh DEK + fresh CSPRNG nonces.
            let subpage_resource_id = ResourceId::new(format!("res_{}", Uuid::new_v4()))?;
            let subpage_blob_name = OpaqueBlobName::random();
            let subpage_blob_addr =
                BlobAddress::new(storage_ws_id, BlobId::new(subpage_blob_name.as_str())?);
            let sub_dek_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
            let sub_dek_key = PayloadKey::from_secret_buffer(sub_dek_buf.try_clone()?)?;
            let sub_dek_buf_handle = op_registry.register_secret(sub_dek_buf);
            let sub_dek_key_handle = op_registry.register_secret(sub_dek_key);

            let subpage_leaf = subpage_path
                .rsplit('/')
                .next()
                .unwrap_or("Subpage.md")
                .to_owned();
            let mut subpage_meta = DocumentMetadata::new(
                subpage_leaf,
                subpage_path.clone(),
                "text/markdown".to_owned(),
                1,
                now,
                now,
            )?;
            subpage_meta.plaintext_size = Some(u64::try_from(initial_len).unwrap_or(u64::MAX));
            let subpage_meta_handle = op_registry.register_secret(subpage_meta);

            let mut subpage_ct = Vec::new();
            content_handle.with_lock(|pt| {
                subpage_meta_handle.with_lock(|meta| {
                    sub_dek_key_handle.with_lock(|key| {
                        seal_blob_stream(
                            &crypto_ws_id,
                            &subpage_blob_name,
                            meta,
                            cipher_suite,
                            key,
                            subpage_resource_id.as_str().as_bytes(),
                            DEFAULT_CHUNK_SIZE,
                            Cursor::new(pt.expose_secret().as_bytes()),
                            &mut subpage_ct,
                        )
                    })
                })
            })?;
            let subpage_sha256 = sha256_bytes(&subpage_ct);
            content_handle.purge_now();
            subpage_meta_handle.purge_now();
            sub_dek_key_handle.purge_now();

            let (
                subpage_envelopes,
                subpage_workspace_wrapped_dek,
                subpage_wrapping_mode,
                subpage_wk_version,
            ) = if subpage_restricted {
                let mut envelopes = Vec::with_capacity(subpage_recipients.len());
                for (uid, dev_id, pk) in &subpage_recipients {
                    let env = sub_dek_buf_handle.with_lock(|dek| {
                        wrap_file_dek_for_server(
                            dek,
                            core_ws_id.as_str(),
                            subpage_resource_id.as_str(),
                            uid,
                            dev_id,
                            cipher_suite,
                            1,
                            pk,
                            mctx.strict_pq_posture,
                        )
                    })?;
                    envelopes.push(env);
                }
                (
                    envelopes,
                    None,
                    "restricted_device_envelopes".to_owned(),
                    None,
                )
            } else {
                let wwd = mctx.with_ephemeral_wkek_buf(
                    resolved_keypair.handle(),
                    &op_registry,
                    state.keystore_memory_lock_policy(),
                    |wkek| {
                        sub_dek_buf_handle.with_lock(|dek| {
                            wrap_dek_with_workspace_key_for_server(
                                dek,
                                wkek,
                                core_ws_id.as_str(),
                                subpage_resource_id.as_str(),
                                mctx.manifest_cipher,
                                cipher_suite,
                                mctx.wk_version,
                                1,
                            )
                            .map_err(DesktopError::from)
                        })
                    },
                )?;
                (
                    Vec::new(),
                    Some(wwd),
                    "workspace_wrapped".to_owned(),
                    Some(mctx.wk_version),
                )
            };
            sub_dek_buf_handle.purge_now();
            scrub_stack_frame();

            // Resolve caller commitment signer coords & build signed commitments for both the new
            // subpage (Step E2) and the promoted parent blob (Step E3).
            let (local_ws_for_promote, signer_coords) =
                resolve_caller_commitment_signer_coords_desktop(
                    state,
                    &dpop_api,
                    &session_handle,
                    &core_ws_id,
                    &device_id,
                    resolved_keypair.handle(),
                    mctx.verified_authority.as_ref(),
                    false,
                    now,
                    || {
                        state.verify_workspace_mutation_continuity(
                            active_session_id,
                            initial_switch_epoch,
                            initial_display_purge_epoch,
                            initial_display_guard.as_ref(),
                        )
                    },
                )
                .await?;
            let caller_user_id = session_handle.with_lock(|s| s.user_id.clone());
            let (subpage_blob_commitment, parent_commit_req, parent_signed_commitment) =
                if let Some(coords) = signer_coords {
                    let signed_subpage = build_signed_blob_commitment(
                        resolved_keypair.handle(),
                        &core_ws_id,
                        &subpage_resource_id,
                        1,
                        1,
                        subpage_blob_name.as_str(),
                        subpage_sha256,
                        [0u8; 32],
                        &caller_user_id,
                        &device_id,
                        coords,
                    )
                    .map_err(DesktopError::from)?;
                    let sub_dto =
                        BlobFreshnessCommitmentInputDto::from_signed(&signed_subpage, None);
                    let sub_pin = ResourceCommitmentPinV2 {
                        highest_revision: 1,
                        last_blob_sha256_hex: hex::encode(subpage_sha256),
                        last_commitment_authority_seq: Some(signed_subpage.authority_seq),
                        last_key_version: Some(1),
                    };

                    let signed_parent = build_signed_blob_commitment(
                        resolved_keypair.handle(),
                        &core_ws_id,
                        &parent_resource_id,
                        parent_retrieved.current_key_version,
                        parent_new_revision,
                        new_parent_blob_name.as_str(),
                        promoted_parent_sha256,
                        parent_prev_sha256,
                        &caller_user_id,
                        &device_id,
                        coords,
                    )
                    .map_err(DesktopError::from)?;
                    let parent_req = CommitResourceBlobRequestDto::signed(
                        parent_blob_name.as_str(),
                        parent_retrieved.current_key_version,
                        parent_expected_sha_hex,
                        parent_expected_revision,
                        &signed_parent,
                    );
                    (
                        Some((sub_dto, signed_subpage, sub_pin)),
                        parent_req,
                        Some(signed_parent),
                    )
                } else {
                    if parent_retrieved.has_any_blob_commitment_field()
                        || local_ws_for_promote
                            .as_ref()
                            .is_some_and(|w| w.security_pin.has_any_signed_pin())
                    {
                        resolved_keypair.release_if_ephemeral();
                        mctx.purge_now();
                        return Err(DesktopError::security_verification(
                            ERR_BLOB_ROLLBACK_DETECTED,
                            "cannot promote leaf page without signed blob commitment on a signed workspace".to_owned(),
                        ));
                    }
                    (
                        None,
                        CommitResourceBlobRequestDto::legacy_unsigned_cas(
                            parent_blob_name.as_str(),
                            parent_retrieved.current_key_version,
                            new_parent_blob_name.as_str(),
                        ),
                        None,
                    )
                };

            // Step E1: Stage new subpage blob (`WriteCondition::IfNotExists`).
            state.verify_workspace_mutation_continuity(
                active_session_id,
                initial_switch_epoch,
                initial_display_purge_epoch,
                initial_display_guard.as_ref(),
            )?;
            let committed_subpage_meta = backend
                .put_blob_atomic(
                    &subpage_blob_addr,
                    BlobStream::from_bytes(subpage_ct),
                    WriteCondition::IfNotExists,
                )
                .await?;

            if let Err(err) = state.verify_workspace_mutation_continuity(
                active_session_id,
                initial_switch_epoch,
                initial_display_purge_epoch,
                initial_display_guard.as_ref(),
            ) {
                resolved_keypair.release_if_ephemeral();
                rollback_uncommitted_blob(
                    backend.as_ref(),
                    &subpage_blob_addr,
                    &committed_subpage_meta.version,
                    Some(&mctx),
                )
                .await;
                return Err(err);
            }

            // Step E2: Register subpage wrapped DEK + signed commitment on veil-server.
            // Delete staged subpage blob ONLY on definitive 4xx server rejection (excluding 408/429).
            let create_sub_env_res = {
                let mut session_snapshot = session_handle.with_lock(|s| s.clone());
                let res = if let Some(ref wwd) = subpage_workspace_wrapped_dek {
                    dpop_api
                        .create_workspace_wrapped_resource_with_blob_commitment(
                            &session_snapshot.access_token,
                            session_snapshot.step_up_token.as_ref(),
                            &core_ws_id,
                            &subpage_resource_id,
                            subpage_blob_name.as_str(),
                            1,
                            &[],
                            &device_id,
                            wwd,
                            subpage_blob_commitment.as_ref().map(|(dto, _, _)| dto),
                        )
                        .await
                } else {
                    dpop_api
                        .create_resource_envelopes_with_blob_commitment(
                            &session_snapshot.access_token,
                            session_snapshot.step_up_token.as_ref(),
                            &core_ws_id,
                            &subpage_resource_id,
                            subpage_blob_name.as_str(),
                            1,
                            &[],
                            &device_id,
                            &subpage_envelopes,
                            None,
                            subpage_blob_commitment.as_ref().map(|(dto, _, _)| dto),
                        )
                        .await
                };
                session_snapshot.purge();
                res
            };
            let created_sub_resp = match create_sub_env_res {
                Ok(resp) => resp,
                Err(err) => {
                    resolved_keypair.release_if_ephemeral();
                    if err.is_definitive_server_rejection() {
                        rollback_uncommitted_blob(
                            backend.as_ref(),
                            &subpage_blob_addr,
                            &committed_subpage_meta.version,
                            Some(&mctx),
                        )
                        .await;
                    } else {
                        mctx.purge_now();
                        tracing::warn!(
                            workspace_id = %core_ws_id,
                            resource_id = %subpage_resource_id,
                            opaque_blob_id = %subpage_blob_name,
                            "preserving staged subpage blob after ambiguous Step E2 server outcome"
                        );
                    }
                    return Err(map_dpop_missing_to_vault_locked(err));
                }
            };
            if let Err(err) = verify_create_resource_envelopes_response(
                &core_ws_id,
                &subpage_resource_id,
                &created_sub_resp,
                subpage_blob_name.as_str(),
                1,
                1,
                &subpage_sha256,
                subpage_blob_commitment.as_ref().map(|(_, s, _)| s),
            ) {
                resolved_keypair.release_if_ephemeral();
                mctx.purge_now();
                session_handle.purge_now();
                return Err(DesktopError::from(err));
            }

            if let Some((_, _, subpage_pin)) = subpage_blob_commitment
                && let Err(persist_err) = persist_resource_commitment_pin_blocking(
                    state.session_store(),
                    &core_ws_id,
                    subpage_resource_id.as_str(),
                    subpage_pin,
                    None,
                    now,
                )
                .await
            {
                tracing::warn!(
                    workspace_id = %core_ws_id,
                    resource_id = %subpage_resource_id,
                    error = %persist_err,
                    "post-commit subpage commitment pin persistence failed after Step E2"
                );
            }

            // INVARIANT AFTER STEP E2 SUCCEEDS: `subpage_resource_id` is durably registered on
            // veil-server referencing `subpage_blob_addr` — NEVER delete `subpage_blob_addr` on
            // any Step E3 or Step E4 error!

            // Step E3: Stage promoted parent blob under fresh `new_parent_blob_addr` (`IfNotExists`)
            // and atomically swing `parent_resource_id` via `POST .../commitment` CAS while leaving
            // `parent_blob_addr` 100% untouched on blind storage until Step E4 commits!
            if let Err(err) = state.verify_workspace_mutation_continuity(
                active_session_id,
                initial_switch_epoch,
                initial_display_purge_epoch,
                initial_display_guard.as_ref(),
            ) {
                resolved_keypair.release_if_ephemeral();
                mctx.purge_now();
                session_handle.purge_now();
                return Err(err);
            }
            let staged_parent_meta = match backend
                .put_blob_atomic(
                    &new_parent_blob_addr,
                    BlobStream::from_bytes(promoted_parent_ct),
                    WriteCondition::IfNotExists,
                )
                .await
            {
                Ok(meta) => meta,
                Err(err) => {
                    resolved_keypair.release_if_ephemeral();
                    mctx.purge_now();
                    session_handle.purge_now();
                    return Err(DesktopError::Storage(err));
                }
            };

            if let Err(err) = state.verify_workspace_mutation_continuity(
                active_session_id,
                initial_switch_epoch,
                initial_display_purge_epoch,
                initial_display_guard.as_ref(),
            ) {
                resolved_keypair.release_if_ephemeral();
                rollback_uncommitted_blob(
                    backend.as_ref(),
                    &new_parent_blob_addr,
                    &staged_parent_meta.version,
                    Some(&mctx),
                )
                .await;
                session_handle.purge_now();
                return Err(err);
            }

            let commit_parent_res = {
                let mut session_snapshot = session_handle.with_lock(|s| s.clone());
                let res = dpop_api
                    .commit_resource_blob(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        &core_ws_id,
                        &parent_resource_id,
                        &parent_commit_req,
                    )
                    .await;
                session_snapshot.purge();
                res
            };
            let committed_parent_resp = match commit_parent_res {
                Ok(resp) => resp,
                Err(cli_err) => {
                    resolved_keypair.release_if_ephemeral();
                    if cli_err.is_definitive_server_rejection() {
                        rollback_uncommitted_blob(
                            backend.as_ref(),
                            &new_parent_blob_addr,
                            &staged_parent_meta.version,
                            Some(&mctx),
                        )
                        .await;
                    } else {
                        mctx.purge_now();
                        tracing::warn!(
                            workspace_id = %core_ws_id,
                            resource_id = %parent_resource_id,
                            opaque_blob_id = %new_parent_blob_name,
                            "preserving staged promoted parent blob after ambiguous Step E3 commitment outcome"
                        );
                    }
                    session_handle.purge_now();
                    return Err(map_dpop_missing_to_vault_locked(cli_err));
                }
            };

            let committed_parent_pin = verify_commit_resource_blob_response(
                &core_ws_id,
                &parent_resource_id,
                &committed_parent_resp,
                new_parent_blob_name.as_str(),
                parent_retrieved.current_key_version,
                parent_new_revision,
                &promoted_parent_sha256,
                parent_signed_commitment.as_ref(),
            )
            .map_err(DesktopError::from)?;
            if parent_signed_commitment.is_some()
                && let Err(persist_err) = persist_resource_commitment_pin_blocking(
                    state.session_store(),
                    &core_ws_id,
                    parent_resource_id.as_str(),
                    committed_parent_pin,
                    None,
                    now,
                )
                .await
            {
                tracing::warn!(
                    workspace_id = %core_ws_id,
                    resource_id = %parent_resource_id,
                    error = %persist_err,
                    "post-commit parent commitment pin persistence failed after Step E3"
                );
            }

            // Step E4: Commit BOTH manifest updates in ONE atomic fresh-blob `WorkspaceManifest`
            // CAS revision, pointing `promoted_readme_path` to `new_parent_blob_name`.
            let manifest_rev_res = update_workspace_manifest_with_retry(
                state,
                &dpop_api,
                &session_handle,
                backend.as_ref(),
                &op_registry,
                &crypto_ws_id,
                &mut mctx,
                resolved_keypair.handle(),
                state.keystore_memory_lock_policy(),
                now,
                || {
                    state.verify_workspace_mutation_continuity(
                        active_session_id,
                        initial_switch_epoch,
                        initial_display_purge_epoch,
                        initial_display_guard.as_ref(),
                    )
                },
                |manifest| {
                    let current_entry = manifest.entries.get(&leaf_path);
                    let current_res_id = manifest
                        .custom_attributes
                        .get(&manifest_resource_attr_key(&leaf_path))
                        .map(String::as_str);
                    let entry_matches = current_entry == Some(&parent_blob_name)
                        || (current_entry == Some(&manifest_parent_blob_name)
                            && current_res_id == Some(parent_resource_id.as_str()));
                    if !entry_matches {
                        return Err(DesktopError::Conflict(
                            "parent wiki page changed concurrently before promotion commit"
                                .to_owned(),
                        ));
                    }
                    if manifest_has_case_insensitive_path(manifest, &promoted_readme_path)
                        || manifest_has_file_prefix_collision(manifest, &promoted_readme_path)
                        || manifest_has_case_insensitive_path(manifest, &subpage_path)
                        || manifest_has_file_prefix_collision(manifest, &subpage_path)
                    {
                        return Err(DesktopError::Conflict(
                            "promoted landing page or subpage path collided during commit"
                                .to_owned(),
                        ));
                    }
                    manifest.entries.remove(&leaf_path);
                    manifest
                        .custom_attributes
                        .remove(&manifest_resource_attr_key(&leaf_path));
                    manifest.record_entry(&promoted_readme_path, new_parent_blob_name.clone())?;
                    manifest.custom_attributes.insert(
                        manifest_resource_attr_key(&promoted_readme_path),
                        parent_resource_id.as_str().to_owned(),
                    );
                    manifest.record_entry(&subpage_path, subpage_blob_name.clone())?;
                    manifest.custom_attributes.insert(
                        manifest_resource_attr_key(&subpage_path),
                        subpage_resource_id.as_str().to_owned(),
                    );
                    if subpage_restricted && !surviving_collaborators.is_empty() {
                        set_manifest_shares(
                            manifest,
                            subpage_resource_id.as_str(),
                            &surviving_collaborators,
                        );
                    }
                    Ok(())
                },
            )
            .await;
            resolved_keypair.release_if_ephemeral();
            mctx.purge_now();
            session_handle.purge_now();

            // ADR-005 §3.5.2 Step 2: ZERO in-place compensating `IfMatch` rollback and ZERO
            // deletion of committed `new_parent_blob_addr`, `parent_blob_addr`, or registered
            // `subpage_blob_addr` on Step E4 failure!
            let manifest_revision = match manifest_rev_res {
                Ok(rev) => rev,
                Err(err) => {
                    tracing::warn!(
                        workspace_id = %core_ws_id,
                        promoted_resource_id = %parent_resource_id,
                        subpage_resource_id = %subpage_resource_id,
                        error = %err,
                        "workspace manifest update failed after Step E2/E3 promotion commits; preserving all committed blobs"
                    );
                    return Err(err);
                }
            };

            // ONLY AFTER Step E4 succeeds: best-effort delete superseded `parent_blob_addr`.
            if let Err(del_err) = backend
                .delete_blob(&parent_blob_addr, Some(&parent_orig_blob_meta.version))
                .await
                && !matches!(del_err, StorageError::NotFound { .. })
            {
                tracing::warn!(
                    workspace_id = %core_ws_id,
                    promoted_resource_id = %parent_resource_id,
                    old_parent_blob_id = %parent_blob_name,
                    error = %del_err,
                    "superseded old parent blob deletion failed after leaf promotion commit"
                );
            }

            // Step E5: Close & purge any stale open Rust document session for the promoted resource
            // so no stale `virtual_path` or `blob_version` lingers in RAM!
            let closed_stale_sessions = state.close_document_sessions_for_resource(
                core_ws_id.as_str(),
                parent_resource_id.as_str(),
            );

            tracing::info!(
                workspace_id = %core_ws_id.as_str(),
                promoted_resource_id = %parent_resource_id.as_str(),
                subpage_resource_id = %subpage_resource_id.as_str(),
                opaque_blob_id = %subpage_blob_name.as_str(),
                manifest_revision = manifest_revision,
                closed_stale_sessions = closed_stale_sessions,
                key_wrapping_mode = %subpage_wrapping_mode,
                wk_version = ?subpage_wk_version,
                "atomically promoted Collectives leaf page and created encrypted subpage"
            );

            Ok(CreateWikiPageResponseDto {
                workspace_id: core_ws_id.as_str().to_owned(),
                resource_id: subpage_resource_id.as_str().to_owned(),
                virtual_path: subpage_path,
                opaque_blob_id: subpage_blob_name.as_str().to_owned(),
                manifest_revision,
                promoted_from: Some(leaf_path),
                promoted_to: Some(promoted_readme_path),
                promoted_resource_id: Some(parent_resource_id.as_str().to_owned()),
                closed_stale_sessions,
                key_wrapping_mode: Some(subpage_wrapping_mode),
                wk_version: subpage_wk_version,
            })
        }
    }
}

/// Parses an active open Markdown document (either in `EditorRuntimeManager` for `Editable`
/// sessions or in `DesktopAppState` for `ViewOnly` sessions) into a strictly safe, zero-raw-HTML
/// AST after enforcing display-capture protection, session continuity, access-token & capability-claim
/// expiry, and mandatory `#44` `WatermarkState` verification fail-closed.
pub fn wiki_parse_active_document_inner(
    state: &DesktopAppState,
    editor: &EditorRuntimeManager,
    request: &ParseActiveWikiDocumentRequest,
) -> Result<ParsedMarkdownDocumentDto, DesktopError> {
    state.ensure_sandbox_allowed()?;
    state.ensure_display_capture_protection_for_document_access()?;

    // If an active Editable editor buffer exists, prefer its latest in-memory edits (atomically
    // verifying `expected_session_id` against `owner_session_id`, token/claim expiry, and `#44` watermark!).
    match editor.get_buffer_for_session(
        state,
        request.document_session_id,
        request.expected_session_id,
    ) {
        Ok(buffer) => {
            if buffer.format != EditableDocumentFormat::Markdown {
                return Err(DesktopError::InvalidInput(
                    "active editor session is not a Markdown document".to_owned(),
                ));
            }
            let fallback_title = strip_markdown_extension(&buffer.original_filename).to_owned();
            let raw = match &buffer.content {
                EditableDocumentContent::Markdown { text } => Zeroizing::new(text.clone()),
                _ => {
                    return Err(DesktopError::InvalidInput(
                        "active editor buffer does not contain Markdown content".to_owned(),
                    ));
                }
            };
            parse_markdown_document(&raw, &fallback_title)
        }
        Err(DesktopError::DocumentSessionNotFound(_)) => {
            // Fall back to `DesktopAppState` (e.g. `ViewOnly` Markdown or pre-editor session).
            let now = state.now();
            let watermark = state.watermark_state();
            let (_auth_sid, (raw, fallback_title)) = state.with_active_document_plaintext(
                request.document_session_id,
                request.expected_session_id,
                |auth_session_id, summary, bytes| {
                    watermark.ensure_document_watermark_verified_for_summary(
                        auth_session_id,
                        summary,
                        now,
                        true,
                    )?;
                    let format = crate::viewer::validate_view_only_payload(
                        &summary.virtual_path,
                        &summary.original_filename,
                        &summary.mime_hint,
                        bytes,
                    )?;
                    if format != crate::viewer::ViewOnlyFormat::Markdown {
                        return Err(DesktopError::InvalidInput(
                            "active document session is not a Markdown document".to_owned(),
                        ));
                    }
                    let text = std::str::from_utf8(bytes)
                        .map_err(|_| {
                            DesktopError::InvalidInput(
                                "markdown document is not valid UTF-8".to_owned(),
                            )
                        })?
                        .to_owned();
                    let fallback = strip_markdown_extension(&summary.original_filename).to_owned();
                    Ok((Zeroizing::new(text), fallback))
                },
            )?;
            parse_markdown_document(&raw, &fallback_title)
        }
        Err(err) => Err(err),
    }
}

/// Captures dirty Markdown Wiki bytes into a swap-pinned [`SecretBuffer`] registered in
/// `registry` for local encrypted draft persistence (`#189`).
///
/// - When `markdown_content` is `None`: performs zero-IPC host-side capture directly from
///   `EditorRuntimeManager`.
/// - When `markdown_content` is `Some`: strictly requires an active `Editable`
///   [`EditableDocumentFormat::Markdown`] session (rejecting Basic & LOK sessions fail-closed),
///   validates NUL-free size bounds, synchronizes the host `EditorRuntimeManager` buffer
///   (`dirty = true` so `wiki_parse_active_document_inner` reflects the latest content),
///   immediately purges the incoming `SecretText`, and returns the `SecretBuffer` snapshot.
pub(crate) fn sync_and_capture_wiki_draft(
    state: &DesktopAppState,
    editor: &EditorRuntimeManager,
    document_session_id: Uuid,
    expected_session_id: Option<Uuid>,
    markdown_content: Option<SecretText>,
    registry: &PurgeRegistry,
) -> Result<EditorDraftSnapshot, DesktopError> {
    sync_and_capture_wiki_draft_inner(
        state,
        editor,
        document_session_id,
        expected_session_id,
        markdown_content,
        registry,
        false,
    )
}

fn sync_and_capture_wiki_draft_inner(
    state: &DesktopAppState,
    editor: &EditorRuntimeManager,
    document_session_id: Uuid,
    expected_session_id: Option<Uuid>,
    markdown_content: Option<SecretText>,
    registry: &PurgeRegistry,
    reject_pdf_magic: bool,
) -> Result<EditorDraftSnapshot, DesktopError> {
    state.ensure_sandbox_allowed()?;
    state.ensure_display_capture_protection_for_document_access()?;

    if let Some(secret_text) = markdown_content {
        let secret_handle = registry.register_secret(secret_text);
        if editor.session_format(document_session_id) != Some(EditableDocumentFormat::Markdown) {
            secret_handle.purge_now();
            return Err(DesktopError::InvalidInput(
                "markdown_content is only permitted for active editable Markdown Wiki sessions"
                    .to_owned(),
            ));
        }
        let max_bytes = editor.config().max_document_bytes;
        let validated_res = secret_handle.with_lock(|st| {
            let raw = st.expose_secret();
            if raw.len() > max_bytes {
                return Err(DesktopError::InvalidInput(format!(
                    "markdown content exceeds maximum editable size of {max_bytes} bytes"
                )));
            }
            if raw.as_bytes().contains(&0) {
                return Err(DesktopError::InvalidInput(
                    "markdown content must not contain NUL bytes".to_owned(),
                ));
            }
            if reject_pdf_magic && raw.as_bytes().starts_with(b"%PDF-") {
                return Err(DesktopError::InvalidInput(
                    "markdown content must not contain disguised PDF bytes".to_owned(),
                ));
            }
            Ok::<Zeroizing<String>, DesktopError>(Zeroizing::new(raw.to_owned()))
        });
        secret_handle.purge_now();
        let mut validated_text = validated_res?;

        if let Some(expected) = expected_session_id {
            state.verify_authenticated_session_continuity(expected, Some(document_session_id))?;
        }

        // Compare against active session buffer bytes BEFORE applying an edit so an
        // unchanged `markdown_content` tick never dirties a clean Markdown session or
        // triggers a redundant `.vdraft` encryption/write.
        let current_snap = editor.export_draft_secret_buffer(
            state,
            document_session_id,
            expected_session_id,
            registry,
        )?;
        if current_snap.format != EditableDocumentFormat::Markdown {
            current_snap.plaintext_handle.purge_now();
            return Err(DesktopError::InvalidInput(
                "markdown_content is only permitted for active editable Markdown Wiki sessions"
                    .to_owned(),
            ));
        }
        let unchanged = current_snap.plaintext_handle.with_lock(|cur_buf| {
            let cur_slice = cur_buf.try_as_slice().map_err(DesktopError::from)?;
            Ok::<bool, DesktopError>(cur_slice == validated_text.as_bytes())
        })?;
        if unchanged {
            return Ok(current_snap);
        }
        current_snap.plaintext_handle.purge_now();

        let text = std::mem::take(&mut *validated_text);
        let _updated = editor.apply_edit(
            state,
            EditorApplyEditRequest {
                document_session_id,
                operation: EditorEditOperation::ReplaceText { text },
            },
        )?;
    }

    editor.export_draft_secret_buffer(state, document_session_id, expected_session_id, registry)
}

/// Validates an optional `markdown_content` payload strictly BEFORE mutating any editor state:
/// - Rejects `Some(_)` fail-closed when the active editor session is not Markdown Wiki.
/// - Enforces `<= max_document_bytes`, no NUL bytes, and no disguised `%PDF-` magic header.
/// - Immediately purges the incoming [`SecretText`] and returns a swap-pinned [`SecretBuffer`]
///   snapshot registered in `registry` (syncing the host Markdown buffer when content changed).
pub(crate) fn validate_and_capture_wiki_markdown_content(
    state: &DesktopAppState,
    editor: &EditorRuntimeManager,
    document_session_id: Uuid,
    expected_session_id: Option<Uuid>,
    markdown_content: Option<SecretText>,
    registry: &PurgeRegistry,
) -> Result<EditorDraftSnapshot, DesktopError> {
    sync_and_capture_wiki_draft_inner(
        state,
        editor,
        document_session_id,
        expected_session_id,
        markdown_content,
        registry,
        true,
    )
}

/// Tauri IPC command: creates a new encrypted Markdown wiki page in an `Editable` workspace.
#[tauri::command]
pub async fn wiki_create_page(
    state: State<'_, Arc<DesktopAppState>>,
    request: CreateWikiPageRequest,
) -> Result<CreateWikiPageResponseDto, DesktopError> {
    wiki_create_page_inner(state.inner().as_ref(), request).await
}

/// Tauri IPC command: creates a new encrypted Markdown subpage (promoting a leaf page into
/// `<Page>/Readme.md` + `<Page>/<Subpage>.md` atomically when needed).
#[tauri::command]
pub async fn wiki_create_subpage(
    state: State<'_, Arc<DesktopAppState>>,
    request: CreateWikiSubpageRequest,
) -> Result<CreateWikiPageResponseDto, DesktopError> {
    Box::pin(wiki_create_subpage_inner(state.inner().as_ref(), request)).await
}

/// Tauri IPC command: parses an active Markdown document session into a safe zero-XSS AST.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn wiki_parse_active_document(
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    request: ParseActiveWikiDocumentRequest,
) -> Result<ParsedMarkdownDocumentDto, DesktopError> {
    wiki_parse_active_document_inner(state.inner().as_ref(), editor.inner().as_ref(), &request)
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace_browser::PermissionReason;

    fn sample_entry(virtual_path: &str, resource_id: &str) -> WorkspaceBrowserEntryDto {
        let leaf = virtual_path
            .rsplit('/')
            .next()
            .unwrap_or(virtual_path)
            .to_owned();
        let folder = virtual_path
            .rsplit_once('/')
            .map_or("/", |(d, _)| if d.is_empty() { "/" } else { d })
            .to_owned();
        WorkspaceBrowserEntryDto {
            name: leaf,
            virtual_path: virtual_path.to_owned(),
            folder_path: folder,
            opaque_blob_id: format!("blob_{resource_id}"),
            resource_id: Some(resource_id.to_owned()),
            size_bytes: 128,
            mime_hint: "text/markdown".to_owned(),
            effective_permission: EffectivePermission::Edit,
            permission_reason: PermissionReason::CapabilityEditable,
            hydration: "hydrated".to_owned(),
            sync_status: "synced".to_owned(),
            conflict_blobs: Vec::new(),
        }
    }

    #[test]
    fn collectives_wiki_tree_handles_landing_pages_dual_paths_and_breadcrumbs() {
        let entries = vec![
            sample_entry("/Readme.md", "res_root"),
            sample_entry("/Engineering/README.md", "res_eng"),
            sample_entry("/Engineering/Architecture.md", "res_arch"),
            sample_entry("/Engineering/Runbooks/index.md", "res_runbooks"),
            sample_entry("/Engineering/Runbooks/Incident.markdown", "res_inc"),
            sample_entry("/VirtualOnly/Notes.md", "res_notes"),
            // Dual-path coexistence: `/Section.md` and `/Section/Sub.md` must BOTH appear!
            sample_entry("/Section.md", "res_sec_leaf"),
            sample_entry("/Section/Sub.md", "res_sec_sub"),
            // Non-markdown entry must be excluded from wiki tree
            WorkspaceBrowserEntryDto {
                name: "Diagram.pdf".to_owned(),
                virtual_path: "/Engineering/Diagram.pdf".to_owned(),
                folder_path: "/Engineering".to_owned(),
                opaque_blob_id: "blob_pdf".to_owned(),
                resource_id: Some("res_pdf".to_owned()),
                size_bytes: 4096,
                mime_hint: "application/pdf".to_owned(),
                effective_permission: EffectivePermission::ViewOnly,
                permission_reason: PermissionReason::FormatViewOnly,
                hydration: "hydrated".to_owned(),
                sync_status: "synced".to_owned(),
                conflict_blobs: Vec::new(),
            },
        ];

        let tree = build_wiki_tree(
            "ws_wiki",
            "Engineering Collective",
            CapabilityAccessMode::Editable,
            &entries,
        );
        assert_eq!(tree.total_pages, 8);
        assert_eq!(tree.root_page.as_ref().unwrap().virtual_path, "/Readme.md");
        assert_eq!(
            tree.root_page.as_ref().unwrap().title,
            "Engineering Collective"
        );

        let eng = tree
            .pages
            .iter()
            .find(|n| n.folder_path == "/Engineering")
            .expect("Engineering landing node");
        assert_eq!(eng.virtual_path.as_deref(), Some("/Engineering/README.md"));
        assert!(eng.is_folder_landing);
        assert_eq!(eng.children.len(), 2);

        // Both `/Section` virtual folder AND `/Section.md` leaf must coexist!
        assert!(
            tree.pages
                .iter()
                .any(|n| n.id == "/Section" && n.is_folder_landing)
        );
        assert!(
            tree.pages
                .iter()
                .any(|n| n.id == "/Section.md" && !n.is_folder_landing)
        );

        let crumbs = compute_wiki_breadcrumbs(&tree, "/Engineering/Runbooks/Incident.markdown");
        assert_eq!(crumbs.len(), 4);
        assert_eq!(crumbs[0].label, "Engineering Collective");
        assert_eq!(crumbs[0].virtual_path.as_deref(), Some("/Readme.md"));
        assert_eq!(crumbs[1].label, "Engineering");
        assert_eq!(
            crumbs[1].virtual_path.as_deref(),
            Some("/Engineering/README.md")
        );
        assert_eq!(crumbs[2].label, "Runbooks");
        assert_eq!(
            crumbs[2].virtual_path.as_deref(),
            Some("/Engineering/Runbooks/index.md")
        );
        assert_eq!(crumbs[3].label, "Incident");
        assert!(crumbs[3].is_current);
    }

    #[test]
    fn wiki_link_resolution_supports_relative_md_wikilinks_and_blocks_traversal() {
        let entries = vec![
            sample_entry("/Readme.md", "res_root"),
            sample_entry("/Engineering/Readme.md", "res_eng"),
            sample_entry("/Engineering/Setup.md", "res_setup"),
            sample_entry("/Engineering/Runbooks/Incident.markdown", "res_inc"),
        ];

        assert_eq!(
            resolve_wiki_link(&entries, "/Engineering/Readme.md", "./Setup.md#install"),
            WikiLinkResolution::ResolvedPage {
                virtual_path: "/Engineering/Setup.md".to_owned(),
                resource_id: Some("res_setup".to_owned()),
                fragment: Some("install".to_owned()),
            }
        );

        assert_eq!(
            resolve_wiki_link(&entries, "/Engineering/Setup.md", "../Readme.md"),
            WikiLinkResolution::ResolvedPage {
                virtual_path: "/Readme.md".to_owned(),
                resource_id: Some("res_root".to_owned()),
                fragment: None,
            }
        );

        assert_eq!(
            resolve_wiki_link(
                &entries,
                "/Readme.md",
                "[[Engineering/Runbooks/Incident|On-Call]]"
            ),
            WikiLinkResolution::ResolvedPage {
                virtual_path: "/Engineering/Runbooks/Incident.markdown".to_owned(),
                resource_id: Some("res_inc".to_owned()),
                fragment: None,
            }
        );

        assert_eq!(
            resolve_wiki_link(&entries, "/Readme.md", "#Overview & Goals"),
            WikiLinkResolution::Anchor {
                slug: "overview-goals".to_owned(),
            }
        );

        // Traversal, backslash, percent-encoded traversal, schemes, and non-md targets MUST fail closed.
        for bad in [
            "../../../etc/passwd",
            "..\\..\\secret.md",
            "%2e%2e/%2e%2e/secret.md",
            "%252e%252e/secret.md",
            "javascript:alert(1)",
            "https://evil.example/doc.md",
            "./Diagram.pdf",
            "C:/Windows/win.ini",
        ] {
            assert!(
                matches!(
                    resolve_wiki_link(&entries, "/Engineering/Setup.md", bad),
                    WikiLinkResolution::Rejected { .. }
                ),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn safe_markdown_parser_extracts_frontmatter_gfm_toc_checklists_and_neutralizes_xss() {
        let raw = "\
---
title: \"Security Runbook\"
emoji: \"🛡️\"
tags: [security, ops]
---
# Overview

## Setup

## Setup

> [!WARNING]
> Rotate keys immediately.

- [ ] Audit logs
- [x] Verify watermark

```rust
- [ ] fake task inside code block
fn main() {}
```

| Control | Status |
| :--- | ---: |
| **CSP** | `strict` |

Raw HTML: <script>alert(1)</script> <img src=x onerror=alert(1)> <svg/onload=alert(1)>

[bad1](javascript:alert(1))
[bad2](JaVa\tScRiPt:alert(1))
[bad3](&#106;avascript:alert(1))
[bad4](%6aavascript:alert(1))
[ext](https://evil.example/phish)
[ref][x]
![tracker](https://evil.example/pixel.png)
[ok](./Subpage.md#details)
[[Incident|On-Call Guide]]

[x]: data:text/html,<script>alert(1)</script>
";

        let parsed = parse_markdown_document(raw, "Fallback").expect("parse succeeds");
        assert_eq!(parsed.display_title, "Security Runbook");
        let fm = parsed.frontmatter.as_ref().unwrap();
        assert_eq!(fm.emoji.as_deref(), Some("🛡️"));
        assert_eq!(fm.tags, vec!["security", "ops"]);

        // TOC deduplicates duplicate headings deterministically.
        assert_eq!(parsed.toc.len(), 3);
        assert_eq!(parsed.toc[0].slug, "overview");
        assert_eq!(parsed.toc[1].slug, "setup");
        assert_eq!(parsed.toc[2].slug, "setup-1");

        // All 6 dangerous/external links + 1 blocked image = 7 blocked references.
        assert_eq!(parsed.blocked_external_count, 7);

        // Verify exact 0-based source_line on task checklist items (after 5 frontmatter lines).
        let list_block = parsed
            .blocks
            .iter()
            .find_map(|b| match b {
                MarkdownBlockDto::List { items, .. } => Some(items),
                _ => None,
            })
            .expect("task list present");
        assert_eq!(list_block.len(), 2);
        assert_eq!(list_block[0].checked, Some(false));
        assert_eq!(list_block[0].source_line, 14);
        assert_eq!(list_block[1].checked, Some(true));
        assert_eq!(list_block[1].source_line, 15);

        // Verify callout + table + code block parsed cleanly.
        assert!(parsed.blocks.iter().any(|b| matches!(
            b,
            MarkdownBlockDto::Callout {
                kind: CalloutKind::Warning,
                ..
            }
        )));
        assert!(parsed.blocks.iter().any(|b| matches!(
            b,
            MarkdownBlockDto::Table { alignments, .. }
            if alignments == &[TableAlignment::Left, TableAlignment::Right]
        )));

        // Debug representation must redact plaintext.
        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains("Security Runbook"));
        assert!(!dbg.contains("Rotate keys"));
    }

    #[test]
    fn parser_survives_deeply_nested_adversarial_markdown_without_stack_overflow() {
        let deep_quotes = format!("{}deep", "> ".repeat(600));
        let parsed = parse_markdown_document(&deep_quotes, "Deep").expect("bounded parse");
        assert_ne!(parsed.blocks.len(), 0);
    }

    #[test]
    fn normalize_parent_folder_rejects_double_slash_without_panicking() {
        for bad in [
            "//",
            "///",
            "  //  ",
            "/a//b",
            "/%252e%252e/x",
            "/%25252e%25252e/x",
            "/.hidden",
            "/%20.hidden",
            "/%3a",
            "/Docs/%20.hidden",
            "/Docs/%3a",
        ] {
            let res = normalize_parent_folder_or_file(bad);
            assert!(
                matches!(res, Err(DesktopError::InvalidInput(_))),
                "expected `{bad}` to return InvalidInput, got {res:?}"
            );
        }
        assert_eq!(normalize_parent_folder_or_file("/").unwrap(), "/");
        assert_eq!(normalize_parent_folder_or_file("").unwrap(), "/");
        assert_eq!(
            normalize_parent_folder_or_file("/Engineering/").unwrap(),
            "/Engineering"
        );
    }

    #[test]
    fn parse_inlines_runs_in_linear_time_on_unclosed_delimiters() {
        use std::time::Instant;
        let mut decreasing_ticks = String::from("x ");
        for k in (1..=80).rev() {
            for _ in 0..k {
                decreasing_ticks.push('`');
            }
            decreasing_ticks.push(' ');
        }
        decreasing_ticks.push_str(&"a".repeat(20_000));

        let payloads = [
            "[".repeat(50_000),
            "[[".repeat(25_000),
            "[a](b".repeat(10_000),
            format!("{})", "[a](b".repeat(10_000)),
            "<".repeat(50_000),
            format!("x{}", "`".repeat(25_000)),
            format!("a {}", "`".repeat(16_000)),
            format!("x{}{}", "`".repeat(5_000), "a".repeat(20_000)),
            "```".repeat(20_000),
            format!("x {}", "```".repeat(20_000)),
            decreasing_ticks,
            format!("{}>", "<".repeat(25_000)),
            format!("{}{}>", "<".repeat(10_000), "a".repeat(40_000)),
            format!("{} >", "<a".repeat(25_000)),
            format!("{}[][]", "[".repeat(25_000)),
            format!("{}[{}]", "[".repeat(10_000), "a".repeat(40_000)),
            format!("{}][{}]", "[".repeat(10_000), "a".repeat(40_000)),
            format!("{}]", "![".repeat(15_000)),
            format!("{}]", "![a".repeat(25_000)),
            // With non-empty ref_links table too
            format!("[x]: ./a.md\n\n{}][]", "[".repeat(25_000)),
            format!(
                "[x]: ./a.md\n\n{}][{}]",
                "[".repeat(10_000),
                "a".repeat(40_000)
            ),
            format!("[x]: ./a.md\n\n{}]", "![a".repeat(25_000)),
        ];

        for (idx, payload) in payloads.iter().enumerate() {
            let started = Instant::now();
            let parsed = parse_markdown_document(payload, "Linear").expect("linear parse");
            let elapsed = started.elapsed();
            assert_ne!(parsed.blocks.len(), 0);
            assert!(
                elapsed.as_millis() < 100,
                "payload #{idx} expected linear-time parse (< 100 ms), took {} ms",
                elapsed.as_millis()
            );
        }

        // CommonMark §6.1 atomic exact-length backtick matching:
        // ``code` must remain literal text, while ``foo`bar`` parses as inline code `foo`bar`.
        let unclosed = parse_markdown_document("``code`", "Ticks").unwrap();
        assert!(matches!(
            &unclosed.blocks[0],
            MarkdownBlockDto::Paragraph { inlines, .. }
                if matches!(inlines.as_slice(), [MarkdownInlineDto::Text { text }] if text == "``code`")
        ));
        let exact = parse_markdown_document("``foo`bar``", "Ticks").unwrap();
        assert!(matches!(
            &exact.blocks[0],
            MarkdownBlockDto::Paragraph { inlines, .. }
                if matches!(inlines.as_slice(), [MarkdownInlineDto::Code { code }] if code == "foo`bar")
        ));
    }

    #[test]
    fn parser_blocks_html5_entity_tab_ref_double_encoding_and_ref_images() {
        let raw = "\
[z1](javascript&#00000000000058;alert(1))
[z2](javascript&#58alert(1))
[z3](<javascript&#58alert(1)>)
[z4](&amp;amp;amp;#106;avascript:alert(1))
[z5](&amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;amp;#106;avascript:alert(1))
<javascript&#00000000000058;alert(1)>
[[javascript&#58alert(1)]]
[tabref][r]
[dbl](%252e%252e/secret.md)
[trip](%25252e%25252e/secret.md)
![tracker][img]
![tracker2][]

[r]: java\tscript:alert(1)
[img]: ./local.png
[tracker2]: ./sub.md
";
        let parsed = parse_markdown_document(raw, "Adversarial").expect("parse succeeds");
        assert_eq!(parsed.blocked_external_count, 12);

        let mut internal_links = 0usize;
        let mut blocked_images = 0usize;
        for block in &parsed.blocks {
            if let MarkdownBlockDto::Paragraph { inlines, .. } = block {
                for node in inlines {
                    match node {
                        MarkdownInlineDto::InternalLink { .. } => internal_links += 1,
                        MarkdownInlineDto::BlockedImage { .. } => blocked_images += 1,
                        _ => {}
                    }
                }
            }
        }
        assert_eq!(
            internal_links, 0,
            "zero adversarial links or ref-images may emit InternalLink"
        );
        assert_eq!(
            blocked_images, 2,
            "both reference-style images must emit BlockedImage"
        );

        // HTML5 legacy semicolon-less `&amp` entity decoding MUST classify all 3 variants as DangerousScheme.
        for legacy in [
            "[a](javascript&amp#58;alert(1))",
            "[a](javascript&amp#x3a;alert(1))",
            "[a](javascript&amp&amp#58;alert(1))",
        ] {
            let p = parse_markdown_document(legacy, "LegacyAmp").expect("parse succeeds");
            assert_eq!(p.blocked_external_count, 1, "expected blocked: {legacy}");
            let mut found_dangerous = false;
            for block in &p.blocks {
                if let MarkdownBlockDto::Paragraph { inlines, .. } = block {
                    for node in inlines {
                        assert!(
                            !matches!(node, MarkdownInlineDto::InternalLink { .. }),
                            "legacy &amp payload `{legacy}` must NOT emit InternalLink"
                        );
                        if matches!(
                            node,
                            MarkdownInlineDto::BlockedExternalLink {
                                reason: BlockedUrlReason::DangerousScheme,
                                ..
                            }
                        ) {
                            found_dangerous = true;
                        }
                    }
                }
            }
            assert!(
                found_dangerous,
                "expected `{legacy}` to emit BlockedExternalLink(DangerousScheme)"
            );
        }
    }

    #[test]
    fn path_sanitizers_reject_dotfiles_and_multi_level_percent_encoding() {
        let entries = vec![
            sample_entry("/Readme.md", "res_root"),
            sample_entry("/Engineering/Setup.md", "res_setup"),
        ];
        for bad_target in [
            ".md",
            "..md",
            ".markdown",
            "..markdown",
            "/.md",
            "/..md",
            "/.markdown",
            "%252e%252e/secret.md",
            "%25252e%25252e/secret.md",
        ] {
            assert!(
                matches!(
                    resolve_wiki_link(&entries, "/Engineering/Setup.md", bad_target),
                    WikiLinkResolution::Rejected { .. }
                ),
                "expected resolve_wiki_link to reject `{bad_target}`"
            );
        }

        for bad_seg in [
            ".md",
            "..md",
            ".markdown",
            "..markdown",
            ".hidden",
            "%252e%252e",
            "%25252e%25252e",
        ] {
            assert!(
                matches!(
                    sanitize_subpage_segment(bad_seg),
                    Err(DesktopError::InvalidInput(_))
                ),
                "expected sanitize_subpage_segment to reject `{bad_seg}`"
            );
        }

        for bad_path in [
            "/%252e%252e/x.md",
            "/%25252e%25252e/x.md",
            "/.md",
            "/Docs/.hidden.md",
            "/%20.md",
            "/%20.hidden/x.md",
            "/%3a.md",
        ] {
            assert!(
                matches!(
                    validate_and_normalize_wiki_path(bad_path),
                    Err(DesktopError::InvalidInput(_))
                ),
                "expected validate_and_normalize_wiki_path to reject `{bad_path}`"
            );
        }
    }

    #[test]
    fn four_space_indented_code_block_with_checkbox_is_code_not_list() {
        let raw = "    - [ ] fake indented\n\n- [ ] real task\n";
        let parsed = parse_markdown_document(raw, "Indent").expect("parse succeeds");
        assert_eq!(parsed.blocks.len(), 2);
        assert!(matches!(
            &parsed.blocks[0],
            MarkdownBlockDto::CodeBlock { code, .. } if code == "- [ ] fake indented"
        ));
        assert!(matches!(
            &parsed.blocks[1],
            MarkdownBlockDto::List { items, .. } if items.len() == 1 && items[0].checked == Some(false) && items[0].source_line == 2
        ));
    }

    #[test]
    fn non_ascii_or_tab_prefixed_blockquotes_and_markers_never_spin_or_truncate() {
        let payloads = [
            " \t>\n\n# Real Heading\n\nBody paragraph.",
            "   \t>\n\n# Real Heading\n\nBody paragraph.",
            "\u{00A0}> quoted\n\n# Real Heading\n\nBody paragraph.",
            "\u{3000}> x\n\n# Real Heading\n\nBody paragraph.",
            "\x0c> x\n\n# Real Heading\n\nBody paragraph.",
            "\x0b> x\n\n# Real Heading\n\nBody paragraph.",
            "\u{FEFF}> x\n\n# Real Heading\n\nBody paragraph.",
            "\u{00A0}# Not Heading\n\n# Real Heading\n\nBody paragraph.",
            " \t- not list\n\n# Real Heading\n\nBody paragraph.",
            "\u{00A0}```rs\n\n# Real Heading\n\nBody paragraph.",
        ];

        for payload in payloads {
            let parsed = parse_markdown_document(payload, "Fallback").expect("parse succeeds");
            assert!(
                parsed.blocks.len() <= 4,
                "payload `{payload:?}` must not amplify blocks (got {})",
                parsed.blocks.len()
            );
            assert!(
                parsed.toc.iter().any(|h| h.text == "Real Heading"),
                "payload `{payload:?}` must preserve subsequent `# Real Heading` in TOC (got {:?})",
                parsed.toc
            );
            assert!(
                parsed.blocks.iter().any(|b| matches!(
                    b,
                    MarkdownBlockDto::Paragraph { inlines, .. }
                        if flatten_inlines_plain_text(inlines).contains("Body paragraph.")
                )),
                "payload `{payload:?}` must not truncate trailing paragraphs"
            );
        }

        // Minimal 3-byte `" \t>"` must produce exactly 1 paragraph block (never 16,384 empty blockquotes).
        let minimal = parse_markdown_document(" \t>", "Min").expect("parse succeeds");
        assert_eq!(minimal.blocks.len(), 1);
        assert!(matches!(
            &minimal.blocks[0],
            MarkdownBlockDto::Paragraph { .. }
        ));

        // Valid CommonMark §5.1 blockquotes (0..=3 ASCII spaces before `>`) still parse as Blockquote/Callout.
        let valid_bq = parse_markdown_document("   > Valid quote\n> [!NOTE]\n> Callout body", "BQ")
            .expect("parse succeeds");
        assert_eq!(valid_bq.blocks.len(), 1);
        assert!(matches!(
            &valid_bq.blocks[0],
            MarkdownBlockDto::Blockquote { .. }
        ));
    }

    #[test]
    fn demoted_landing_pages_preserve_breadcrumbs_without_cross_wiring() {
        let entries = vec![
            sample_entry("/Readme.md", "res_root_readme"),
            sample_entry("/index.md", "res_root_index"),
            sample_entry("/Precedence/Readme.md", "res_prec_readme"),
            sample_entry("/Precedence/index.md", "res_prec_index"),
            sample_entry("/Solo/index.md", "res_solo_index"),
        ];
        let tree = build_wiki_tree(
            "ws_prec",
            "Probe Wiki",
            CapabilityAccessMode::Editable,
            &entries,
        );

        // 1. Demoted `/Precedence/index.md` alongside `/Precedence/Readme.md` emits 3 crumbs
        //    with exact `virtual_path` <-> `resource_id` alignment (zero cross-wiring!).
        let prec_index = compute_wiki_breadcrumbs(&tree, "/Precedence/index.md");
        assert_eq!(prec_index.len(), 3);
        assert_eq!(
            (
                prec_index[0].label.as_str(),
                prec_index[0].virtual_path.as_deref(),
                prec_index[0].resource_id.as_deref(),
                prec_index[0].is_current,
            ),
            (
                "Probe Wiki",
                Some("/Readme.md"),
                Some("res_root_readme"),
                false
            )
        );
        assert_eq!(
            (
                prec_index[1].label.as_str(),
                prec_index[1].virtual_path.as_deref(),
                prec_index[1].resource_id.as_deref(),
                prec_index[1].is_current,
            ),
            (
                "Precedence",
                Some("/Precedence/Readme.md"),
                Some("res_prec_readme"),
                false,
            )
        );
        assert_eq!(
            (
                prec_index[2].label.as_str(),
                prec_index[2].virtual_path.as_deref(),
                prec_index[2].resource_id.as_deref(),
                prec_index[2].is_current,
            ),
            (
                "index",
                Some("/Precedence/index.md"),
                Some("res_prec_index"),
                true,
            )
        );

        // 2. Winning `/Precedence/Readme.md` stays a 2-crumb folder landing page.
        let prec_readme = compute_wiki_breadcrumbs(&tree, "/Precedence/Readme.md");
        assert_eq!(prec_readme.len(), 2);
        assert_eq!(
            (
                prec_readme[1].label.as_str(),
                prec_readme[1].virtual_path.as_deref(),
                prec_readme[1].resource_id.as_deref(),
                prec_readme[1].is_current,
            ),
            (
                "Precedence",
                Some("/Precedence/Readme.md"),
                Some("res_prec_readme"),
                true,
            )
        );

        // 3. Demoted root `/index.md` alongside `/Readme.md` emits `[Root (false), index (true)]`.
        let root_index = compute_wiki_breadcrumbs(&tree, "/index.md");
        assert_eq!(root_index.len(), 2);
        assert!(!root_index[0].is_current);
        assert_eq!(
            root_index[0].resource_id.as_deref(),
            Some("res_root_readme")
        );
        assert_eq!(
            (
                root_index[1].label.as_str(),
                root_index[1].virtual_path.as_deref(),
                root_index[1].resource_id.as_deref(),
                root_index[1].is_current,
            ),
            ("index", Some("/index.md"), Some("res_root_index"), true)
        );

        // 4. Sole `/Solo/index.md` remains the winning landing page (2 crumbs).
        let solo = compute_wiki_breadcrumbs(&tree, "/Solo/index.md");
        assert_eq!(solo.len(), 2);
        assert_eq!(
            (
                solo[1].label.as_str(),
                solo[1].virtual_path.as_deref(),
                solo[1].resource_id.as_deref(),
                solo[1].is_current,
            ),
            ("Solo", Some("/Solo/index.md"), Some("res_solo_index"), true)
        );
    }

    #[test]
    fn manifest_winning_folder_landing_matches_tree_precedence() {
        let now = chrono::Utc::now();
        let mut manifest = WorkspaceManifest::new(
            veil_crypto::WorkspaceId::random(),
            "Probe Wiki",
            1,
            now,
            now,
        )
        .expect("construct manifest");
        for p in [
            "/Readme.md",
            "/index.md",
            "/Precedence/Readme.md",
            "/Precedence/index.md",
            "/Solo/index.md",
            "/Tie/index.md",
            "/Tie/index.markdown",
        ] {
            manifest
                .record_entry(p, OpaqueBlobName::random())
                .expect("record manifest entry");
        }
        assert!(is_winning_folder_landing_in_manifest(
            &manifest,
            "/Readme.md"
        ));
        assert!(!is_winning_folder_landing_in_manifest(
            &manifest,
            "/index.md"
        ));
        assert!(is_winning_folder_landing_in_manifest(
            &manifest,
            "/Precedence/Readme.md"
        ));
        assert!(!is_winning_folder_landing_in_manifest(
            &manifest,
            "/Precedence/index.md"
        ));
        assert!(is_winning_folder_landing_in_manifest(
            &manifest,
            "/Solo/index.md"
        ));
        // Equal-priority tie-break (`index.markdown` < `index.md` lexicographically) matches `build_wiki_tree`.
        let tie_entries = vec![
            sample_entry("/Tie/index.md", "res_tie_md"),
            sample_entry("/Tie/index.markdown", "res_tie_markdown"),
        ];
        let tie_tree = build_wiki_tree(
            "ws_tie",
            "Tie",
            CapabilityAccessMode::Editable,
            &tie_entries,
        );
        let tie_winner = find_folder_node(&tie_tree.pages, "/Tie")
            .and_then(|n| n.virtual_path.as_deref())
            .expect("tie folder landing winner");
        assert_eq!(tie_winner, "/Tie/index.markdown");
        assert!(is_winning_folder_landing_in_manifest(&manifest, tie_winner));
        assert!(!is_winning_folder_landing_in_manifest(
            &manifest,
            "/Tie/index.md"
        ));
    }

    #[test]
    fn parse_markdown_document_bounds_inline_nodes_and_table_rows() {
        use std::fmt::Write as _;

        fn count_inlines(nodes: &[MarkdownInlineDto]) -> usize {
            nodes
                .iter()
                .map(|n| {
                    1 + match n {
                        MarkdownInlineDto::Strong { children }
                        | MarkdownInlineDto::Emphasis { children }
                        | MarkdownInlineDto::Strikethrough { children }
                        | MarkdownInlineDto::InternalLink {
                            label: children, ..
                        } => count_inlines(children),
                        _ => 0,
                    }
                })
                .sum()
        }

        // 100k inline emphasis spans degrade gracefully to literal text after MAX_MARKDOWN_INLINE_NODES.
        let massive_inlines = "*a* ".repeat(MAX_MARKDOWN_INLINE_NODES + 5_000);
        let parsed = parse_markdown_document(&massive_inlines, "Bomb").unwrap();
        let total_non_text_inline_nodes: usize = parsed
            .blocks
            .iter()
            .map(|b| match b {
                MarkdownBlockDto::Paragraph { inlines, .. } => count_inlines(inlines),
                _ => 0,
            })
            .sum();
        assert!(total_non_text_inline_nodes <= MAX_MARKDOWN_INLINE_NODES * 3);

        // Table with MAX_TABLE_ROWS + 50 rows is bounded cleanly at MAX_TABLE_ROWS.
        let mut big_table = String::from("| H1 | H2 |\n| --- | --- |\n");
        for r in 0..(MAX_TABLE_ROWS + 50) {
            let _ = writeln!(big_table, "| r{r} | v{r} |");
        }
        let parsed_table = parse_markdown_document(&big_table, "Table").unwrap();
        let MarkdownBlockDto::Table { rows, .. } = &parsed_table.blocks[0] else {
            panic!("expected Table block");
        };
        assert_eq!(rows.len(), MAX_TABLE_ROWS);
    }

    #[test]
    fn parse_markdown_document_rejects_line_bomb_bounds_ref_urls_tables_and_toc() {
        use std::fmt::Write as _;

        // 1. Pre-split line bomb (> MAX_MARKDOWN_LINES) rejected cleanly before splitting.
        let line_bomb = "\n".repeat(MAX_MARKDOWN_LINES + 5);
        assert!(parse_markdown_document(&line_bomb, "LineBomb").is_err());

        // 2. Oversized ref-link destination (> MAX_REF_URL_BYTES) is ignored safely.
        let huge_ref_doc = format!(
            "[a]: https://example.com/{}\n\n{}",
            "x".repeat(MAX_REF_URL_BYTES + 200),
            "[a][a] ".repeat(100)
        );
        let parsed_huge_ref = parse_markdown_document(&huge_ref_doc, "HugeRef").unwrap();
        assert_eq!(parsed_huge_ref.blocked_external_count, 0);

        // 3. Repeated references to a max-size percent-encoded URL use cached classification
        //    and respect cumulative MAX_TOTAL_INLINE_URL_BYTES.
        let encoded_ref_doc = format!(
            "[a]: https://example.com/{}\n\n{}",
            "%25".repeat(600),
            "[a][a] ".repeat(1_500)
        );
        let parsed_ref = parse_markdown_document(&encoded_ref_doc, "EncodedRef").unwrap();
        assert_eq!(parsed_ref.blocked_external_count, 1_500);
        let total_display_bytes: usize = parsed_ref
            .blocks
            .iter()
            .map(|b| match b {
                MarkdownBlockDto::Paragraph { inlines, .. } => inlines
                    .iter()
                    .map(|n| match n {
                        MarkdownInlineDto::BlockedExternalLink { display_target, .. } => {
                            display_target.len()
                        }
                        _ => 0,
                    })
                    .sum(),
                _ => 0,
            })
            .sum();
        assert!(total_display_bytes <= MAX_TOTAL_INLINE_URL_BYTES);

        // 4. Multi-table GFM cell bomb is strictly capped at cumulative MAX_TABLE_CELLS.
        let header = format!(
            "|{}|\n|{}|\n",
            (0..MAX_TABLE_COLUMNS)
                .map(|c| format!("H{c}"))
                .collect::<Vec<_>>()
                .join("|"),
            (0..MAX_TABLE_COLUMNS)
                .map(|_| "---")
                .collect::<Vec<_>>()
                .join("|"),
        );
        let mut multi_table = String::new();
        for _ in 0..10 {
            multi_table.push_str(&header);
            for _ in 0..400 {
                multi_table.push_str("|x|\n");
            }
            multi_table.push('\n');
        }
        let parsed_tables = parse_markdown_document(&multi_table, "Tables").unwrap();
        let total_cells: usize = parsed_tables
            .blocks
            .iter()
            .map(|b| match b {
                MarkdownBlockDto::Table { headers, rows, .. } => {
                    headers.len() + rows.iter().map(Vec::len).sum::<usize>()
                }
                _ => 0,
            })
            .sum();
        assert!(total_cells > 0);
        assert!(total_cells <= MAX_TABLE_CELLS);

        // 5. TOC heading entries are capped at MAX_TOC_HEADINGS.
        let mut many_headings = String::new();
        for idx in 0..(MAX_TOC_HEADINGS + 100) {
            let _ = writeln!(many_headings, "# Heading {idx}");
        }
        let parsed_toc = parse_markdown_document(&many_headings, "Toc").unwrap();
        assert_eq!(parsed_toc.toc.len(), MAX_TOC_HEADINGS);
    }

    #[test]
    fn build_wiki_tree_enforces_direct_node_and_path_byte_budgets() {
        fn count_wiki_nodes(nodes: &[WikiPageNodeDto]) -> usize {
            nodes
                .iter()
                .map(|n| 1 + count_wiki_nodes(&n.children))
                .sum()
        }

        // Direct caller passing entries that expand deep folder paths must stay within budget.
        let mut entries = Vec::new();
        for idx in 0..1_200 {
            let path = format!("/a{idx}/b{idx}/c{idx}/d{idx}/e{idx}/page.md");
            entries.push(sample_entry(&path, &format!("res_{idx}")));
        }
        let bounded = build_wiki_tree_with_limits(
            "ws_cap",
            "Cap",
            CapabilityAccessMode::Editable,
            &entries,
            500,
            MAX_WIKI_TREE_PATH_BYTES,
        );
        assert!(count_wiki_nodes(&bounded.pages) <= 500);
        assert!(bounded.total_pages < entries.len());

        let byte_bounded = build_wiki_tree_with_limits(
            "ws_cap_bytes",
            "CapBytes",
            CapabilityAccessMode::Editable,
            &entries,
            MAX_WIKI_TREE_NODES,
            4_096,
        );
        assert!(byte_bounded.total_pages < entries.len());
    }
}
