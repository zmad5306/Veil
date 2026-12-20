//! Cross-platform Tauri v2 desktop application shell for Veil.
//!
//! # Architecture & Zero-Knowledge Boundary (HLR §4, §5, §7; Issue #33)
//! - Links directly to `veil-core`, `veil-crypto`, `veil-storage`, and `veil-cli`'s
//!   verified API client, pinned Ed25519 capability verification, and encrypted
//!   device keystore primitives without duplicating cryptography.
//! - Keeps `veil-core` strictly free of OS/UI/windowing dependencies.
//! - Exposes only high-level typed Tauri IPC commands (`app_status`, `session_state`,
//!   `login`, `verify_totp`, `unlock_vault`, `refresh_session`, `logout`, `lock_session`,
//!   `list_workspace_entries`, `open_document_session`, `close_document_session`).
//! - Raw private keys, WKEKs, DEKs, keystore passphrases, bearer/refresh/step-up
//!   tokens, and decrypted document plaintexts NEVER cross IPC into `WebView` JS memory.
//! - Enforces top-level navigation lockdown (`veil-nav-guard` plugin + window
//!   `on_navigation`) and denies all `window.open` / popup creations (`NewWindowResponse::Deny`).
//! - Window close (`WindowEvent::CloseRequested` / `Destroyed`), application exit
//!   (`RunEvent::ExitRequested` / `Exit`), logout, and session-lock hooks immediately
//!   invoke `PurgeRegistry::on_file_close()` and full session zeroization across all
//!   open Rust-side document sessions.

#![forbid(unsafe_code)]

pub mod device_pairing;
pub mod display_protection;
pub mod document_create;
pub mod draft_ipc;
pub mod draft_store;
pub mod edit_lease;
pub mod editor_io;
pub mod editor_runtime;
pub mod error;
pub mod ipc;
pub mod lok_bridge;
pub mod markdown_wiki;
mod ooxml;
pub mod sandbox_posture;
pub mod security;
pub mod state;
pub(crate) mod verification_adapter;
pub mod viewer;
pub mod watermark;
pub mod workspace_browser;
pub mod workspace_keys;
pub mod workspace_manage;

use std::sync::Arc;

use tauri::webview::NewWindowResponse;
use tauri::{Emitter as _, Manager as _, RunEvent, WebviewWindowBuilder, WindowEvent};

pub use crate::device_pairing::{
    ApprovePairedDeviceRequest, ApprovePairedDeviceResponseDto, approve_paired_device_inner,
};
pub use crate::display_protection::{
    DISPLAY_PROTECTION_MAIN_THREAD_TIMEOUT, DisplayProtectionConfig, DisplayProtectionEnforcement,
    DisplayProtectionManager, DisplayProtectionSnapshotDto, ENV_DISPLAY_CAPTURE_ENFORCEMENT,
    ENV_DISPLAY_CAPTURE_MODE, EVENT_DISPLAY_PROTECTION_STATUS, WindowDisplayProtectionDto,
    handle_display_protection_loss,
};
pub use crate::document_create::{
    CreateOfficeDocumentRequest, CreatedDocumentDto, MAX_DOCUMENT_BLOB_BYTES,
    MAX_DOCUMENT_BLOB_FRAMING_OVERHEAD_BYTES, MAX_DOCUMENT_SEGMENT_BYTES,
    MAX_UPLOAD_PLAINTEXT_BYTES, OfficeDocumentFormat, UploadFailureDto, UploadFilesResultDto,
    UploadWorkspaceFilesRequest, UploadedDocumentDto, create_office_document_inner,
    infer_document_mime_type, is_reserved_manifest_name, join_folder_and_filename,
    normalize_office_filename, normalize_target_folder_path,
    upload_workspace_files_from_paths_inner, upload_workspace_files_from_paths_with_limit_inner,
    upload_workspace_files_with_picker_inner, validate_document_filename,
};
pub use crate::draft_ipc::{
    DiscardDocumentDraftRequest, DiscardDocumentDraftResponseDto, IDLE_LOCK_DRAFT_FLUSH_TIMEOUT,
    ListRecoverableDraftsRequest, ListRecoverableDraftsResponseDto, RecoverableDraftSummaryDto,
    RestoreDocumentDraftRequest, RestoreDocumentDraftResponseDto, SaveDocumentDraftRequest,
    SaveDocumentDraftResponseDto, discard_document_draft_inner, list_recoverable_drafts_inner,
    lock_session_with_bounded_draft_flush, restore_document_draft_inner, save_document_draft_inner,
};
pub use crate::draft_store::{
    DEFAULT_DRAFT_TTL_SECONDS, DEFAULT_MAX_DRAFT_PLAINTEXT_BYTES,
    DEFAULT_MAX_DRAFTS_PER_USER_DEVICE, DRAFT_FILE_EXTENSION, DRAFT_FRAMING_OVERHEAD_BYTES,
    DRAFT_TMP_SUFFIX, DRAFTS_SUBDIR, DraftDeviceKeyPair, DraftEditorKind, DraftHeader,
    DraftMetadata, DraftRecipientPublicKey, DraftScope, DraftStoreConfig, EncryptedDraftStore,
    MAX_DRAFT_DIR_SCAN_ENTRIES, MAX_DRAFT_FUTURE_CLOCK_SKEW_SECONDS, MAX_DRAFT_HEADER_SCAN_BYTES,
    OPAQUE_DRAFT_ID_PREFIX, OpenedDraft, SealedDraft, derive_opaque_draft_id,
    is_valid_opaque_draft_id, recipient_public_key_for_device,
};
pub use crate::edit_lease::{
    AcquireDocumentEditLeaseRequest, DEFAULT_EDIT_LEASE_HEARTBEAT_INTERVAL, DocumentEditLeaseDto,
    LEASE_HEARTBEAT_REQUEST_TIMEOUT, LEASE_RELEASE_TIMEOUT, ListWorkspaceEditLeasesRequest,
    MAX_EDIT_LEASE_HEARTBEAT_INTERVAL, MAX_WORKSPACE_EDIT_LEASES_LIMIT,
    MIN_EDIT_LEASE_HEARTBEAT_INTERVAL, OPEN_EDIT_LEASE_TIMEOUT, ReleaseDocumentEditLeaseRequest,
    ReleaseDocumentEditLeaseResponseDto, WINDOW_CLOSE_LEASE_RELEASE_TIMEOUT,
    WorkspaceEditLeaseEntryDto, WorkspaceEditLeasesDto, acquire_document_edit_lease_inner,
    list_workspace_edit_leases_inner, release_document_edit_lease_inner,
};
pub use crate::editor_io::{
    ChannelPurgeObserver, DEFAULT_ANONYMOUS_PIPE_TIMEOUT, EditorIoChannelMetricsDto,
    EditorIoCloseRequest, EditorIoCloseResponseDto, EditorIoOpenRequest, EditorIoOpenResponseDto,
    EditorIoService, EditorSaveDocumentRequest, EditorSaveDocumentResponseDto, EditorSavePolicy,
    ForceOverwriteDocumentSessionRequest, ForceOverwriteDocumentSessionResponseDto,
    MemoryTransportKind, ReloadDocumentSessionRequest, ReloadDocumentSessionResponseDto,
    SaveDocumentAsCopyRequest, SaveDocumentAsCopyResponseDto,
    force_overwrite_document_session_inner, parse_optional_cipher_suite,
    reload_document_session_inner, save_document_as_copy_inner, stream_bytes_via_memory_pipe,
    stream_through_anonymous_stdio_pipe, stream_through_anonymous_stdio_pipe_with_executor,
    stream_through_anonymous_stdio_pipe_with_posture,
    stream_through_anonymous_stdio_pipe_with_timeout,
};
pub use crate::editor_runtime::{
    DocxDocument, EditableDocumentContent, EditableDocumentFormat, EditorApplyEditRequest,
    EditorBackendStatus, EditorBindConfig, EditorBindEndpoint, EditorBufferDto,
    EditorCloseSessionRequest, EditorCloseSessionResponseDto, EditorEditOperation,
    EditorGetBufferRequest, EditorHealthDto, EditorOpenSessionRequest, EditorPersistenceHardening,
    EditorRuntimeBackend, EditorRuntimeConfig, EditorRuntimeHealth, EditorRuntimeManager,
    EditorTeardownSummary, EphemeralLibreOfficeProfile, HARDENED_LIBREOFFICE_REGISTRY_XCU,
    LocalHeadlessEditorBackend, LocalHeadlessEditorConfig, PptxDocument, PptxSlide,
    SimulatedBackendMetrics, SimulatedEditorBackend, XlsxDocument, XlsxSheet, parse_document_bytes,
    path_to_file_uri, reserialize_document_content_preserving_package, serialize_document_content,
};
pub use crate::error::{DesktopError, IpcErrorDto};
pub use crate::ipc::{
    AppStatusDto, CloseDocumentSessionRequest, CloseDocumentSessionResponseDto,
    DocumentAccessGrantDto, DocumentAccessListDto, EVENT_SESSION_LOCKED, EVENT_SESSION_PURGED,
    EVENT_WINDOW_CLOSE_REQUESTED, ListDocumentAccessRequest, ListWorkspaceEntriesRequest,
    LockSessionResponseDto, LoginRequest, LogoutResponseDto, OpenDocumentSessionDto,
    OpenDocumentSessionRequest, RevokeDocumentAccessRequest, RevokeDocumentAccessResponseDto,
    SessionPurgeEventDto, SessionStateDto, SetWindowFullscreenRequest, ShareDocumentResponseDto,
    ShareDocumentWithUserRequest, UnlockVaultRequest, VerifyTotpRequest, WorkspaceEntriesDto,
    WorkspaceEntryDto,
};
pub use crate::lok_bridge::{
    ChannelLokEventSink, DEFAULT_LOK_IPC_TIMEOUT, EVENT_LOK_CELL_ADDRESS, EVENT_LOK_CELL_FORMULA,
    EVENT_LOK_CURSOR, EVENT_LOK_DOCUMENT_SIZE_CHANGED, EVENT_LOK_INVALIDATE_TILES,
    EVENT_LOK_PARTS_CHANGED, EVENT_LOK_SELECTION, EVENT_LOK_STATE_CHANGED,
    LOK_TILE_BINARY_HEADER_BYTES, LokBridgeConfig, LokBridgeManager, LokCommandAckDto,
    LokDocumentSessionRefRequest, LokEventSink, LokInitialEventDto, LokOpenDocumentRequest,
    LokOpenDocumentResponseDto, LokPostKeyRequest, LokPostMouseRequest, LokPostUnoCommandRequest,
    LokRenderPartPreviewRequest, LokRenderTileRequest, LokRuntimeStatusDto, LokSelectTextRequest,
    LokSetCellFormulaRequest, LokSetClientZoomRequest, LokSetPartRequest, LokWorkerLaunchMode,
    MAX_CONCURRENT_LOK_SESSIONS, NoopLokEventSink, TauriLokEventSink, VEIL_LOK_WORKER_BIN_ENV,
    discover_worker_binary, discover_worker_binary_with_inputs, encode_tile_binary_payload,
    validate_worker_binary_path, worker_binary_filename,
};
pub use crate::markdown_wiki::{
    BlockedUrlReason, CalloutKind, CreateWikiPageRequest, CreateWikiPageResponseDto,
    CreateWikiSubpageRequest, MarkdownBlockDto, MarkdownFrontmatterDto, MarkdownInlineDto,
    MarkdownListItemDto, ParseActiveWikiDocumentRequest, ParsedMarkdownDocumentDto, TableAlignment,
    WikiBreadcrumbDto, WikiLinkResolution, WikiPageNodeDto, WikiPageRefDto, WikiTocEntryDto,
    WorkspaceWikiTreeDto, build_wiki_tree, compute_wiki_breadcrumbs, derive_page_title_from_path,
    extract_frontmatter_and_body, is_markdown_virtual_path, landing_page_priority,
    parse_markdown_document, resolve_wiki_link, sanitize_subpage_segment, slugify_heading,
    strip_markdown_extension, validate_and_normalize_wiki_path, wiki_create_page_inner,
    wiki_create_subpage_inner, wiki_parse_active_document_inner,
};
pub use crate::sandbox_posture::{
    DesktopSecurityPostureDto, ENV_SANDBOX_MODE, ENV_SANDBOX_STRICT, SandboxPostureManager,
    SandboxSecurityConfig, WorkerFailurePhase,
};
pub use crate::security::{
    ALLOWED_CAPABILITY_PERMISSIONS, DESKTOP_CAPABILITY_JSON, TAURI_CONFIG_JSON,
    is_allowed_navigation_url, is_allowed_navigation_url_for_profile, validate_capability_config,
    validate_csp_policy, validate_embedded_security_configs, validate_tauri_security_config,
};
pub use crate::state::{
    DesktopAppState, DesktopRuntimeConfig, ENV_KEYSTORE_MEMORY_LOCK_POLICY, ENV_STORAGE_BACKEND,
    LocalDiscoveredWorkspace, PurgeSummary, SessionLifecycleStatus, StorageBackendConfig,
};
pub use crate::viewer::{
    ActiveViewerSession, CloseViewOnlyDocumentResponseDto, ViewOnlyDlpPolicyDto,
    ViewOnlyDocumentDescriptorDto, ViewOnlyDocumentRequest, ViewOnlyFormat, ViewerState,
    attach_viewer_purge_hook, close_view_only_document_inner, fetch_view_only_payload_inner,
    open_view_only_descriptor_inner,
};
pub use crate::watermark::{
    DEFAULT_WATERMARK_CACHE_TTL, GetDocumentWatermarkSpecRequest, ReportWatermarkFailClosedRequest,
    UNAVAILABLE_CLIENT_IP_LABEL, WatermarkSpecDto, WatermarkState,
    report_watermark_fail_closed_inner,
};
pub use crate::workspace_browser::{
    BrowseWorkspaceRequest, ChannelSyncEventSink, ConflictDetailDto, DiscoveredWorkspaceDto,
    DiscoveredWorkspacesDto, EVENT_WORKSPACE_SYNC, EffectivePermission, FileClassification,
    MAX_TREE_DEPTH, PermissionReason, SwitchWorkspaceRequest, SyncStatusKind, TauriSyncEventSink,
    WorkspaceBrowserEntryDto, WorkspaceSwitchPurgeDto, WorkspaceSyncEventDto,
    WorkspaceSyncEventSink, WorkspaceSyncManager, WorkspaceSyncSnapshotDto, WorkspaceTreeDto,
    WorkspaceTreeNodeDto, build_workspace_tree, classify_virtual_file,
};
pub use crate::workspace_keys::{
    AccountDeviceSummaryDto, AccountDevicesDto, ListAccountDevicesRequest,
    RevokeAccountDeviceRequest, RevokeAccountDeviceResponseDto, RotateWorkspaceWkekRequest,
    RotateWorkspaceWkekResponseDto, list_account_devices_inner, revoke_account_device_inner,
    rotate_workspace_wkek_inner,
};
pub use crate::workspace_manage::{
    CreateWorkspaceFolderRequest, CreatedWorkspaceFolderDto, DeleteWorkspaceItemRequest,
    DeletedWorkspaceItemDto, MoveWorkspaceItemRequest, MovedWorkspaceItemDto,
    RenameWorkspaceItemRequest, RenamedWorkspaceItemDto, WorkspaceItemKind,
    create_workspace_folder_inner, delete_workspace_item_inner, move_workspace_item_inner,
    rename_workspace_item_inner,
};
pub use veil_cli::StaleRevokedSignerWarning;

/// Builds the hardened Tauri v2 [`tauri::App`] wired to `state`, OS display-capture
/// protection loaded from `VEIL_DISPLAY_CAPTURE_*` environment configuration, the managed
/// [`EditorRuntimeManager`], typed IPC handlers, top-level navigation + popup lockdown,
/// and window-close zeroization hooks.
pub fn build_app(state: Arc<DesktopAppState>) -> Result<tauri::App, DesktopError> {
    let display_protection = Arc::new(DisplayProtectionManager::from_env()?);
    build_app_with_display_protection(state, display_protection)
}

/// Builds the hardened Tauri v2 [`tauri::App`] using an explicit
/// [`DisplayProtectionManager`] (enabling deterministic dependency injection).
#[allow(clippy::too_many_lines)]
pub fn build_app_with_display_protection(
    state: Arc<DesktopAppState>,
    display_protection: Arc<DisplayProtectionManager>,
) -> Result<tauri::App, DesktopError> {
    validate_embedded_security_configs()?;
    state.attach_display_protection(Arc::clone(&display_protection));

    let editor_manager = Arc::new(EditorRuntimeManager::new_with_sandbox_posture(
        state.sandbox_posture_manager(),
    )?);
    let _editor_purge_hook_id = editor_manager.attach_to_desktop_state(&state);
    let editor_io = Arc::new(EditorIoService::new());
    let _editor_io_purge_hook_id = editor_io.attach_to_desktop_state(&state);
    let lok_bridge = Arc::new(LokBridgeManager::new_with_sandbox_posture(
        state.sandbox_posture_manager(),
    ));
    let _lok_purge_hook_id = lok_bridge.attach_to_desktop_state(&state, &editor_io);
    let setup_lok_bridge = Arc::clone(&lok_bridge);
    let sync_manager = Arc::new(WorkspaceSyncManager::new());
    let _sync_purge_hook_id = sync_manager.attach_purge_hook(&state);
    let window_state = Arc::clone(&state);
    let setup_state = Arc::clone(&state);
    let setup_display_protection = Arc::clone(&display_protection);
    let event_display_protection = Arc::clone(&display_protection);
    let viewer_state = Arc::new(ViewerState::new());
    let _viewer_purge_hook = attach_viewer_purge_hook(&state, &viewer_state);
    let watermark_state = state.watermark_state();

    let nav_guard_plugin = tauri::plugin::Builder::<tauri::Wry, ()>::new("veil-nav-guard")
        .on_navigation(|_webview, url| is_allowed_navigation_url(url))
        .build();

    tauri::Builder::default()
        .plugin(nav_guard_plugin)
        .manage(state)
        .manage(display_protection)
        .manage(editor_manager)
        .manage(editor_io)
        .manage(lok_bridge)
        .manage(sync_manager)
        .manage(viewer_state)
        .manage(watermark_state)
        .setup(move |app| {
            if let Ok(resource_dir) = app.path().resource_dir() {
                setup_lok_bridge.set_app_resources_dir(resource_dir);
            }
            let main_cfg = app
                .config()
                .app
                .windows
                .iter()
                .find(|w| w.label == "main")
                .cloned()
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "missing `main` window configuration in tauri.conf.json",
                    )
                })?;

            let window = WebviewWindowBuilder::from_config(app.handle(), &main_cfg)?
                .incognito(true)
                .content_protected(true)
                .devtools(cfg!(debug_assertions))
                .on_navigation(is_allowed_navigation_url)
                .on_new_window(|_url, _features| NewWindowResponse::Deny)
                .build()?;

            if let Err(err) =
                setup_display_protection.protect_webview_window(&window, "window_created")
            {
                tracing::error!(
                    window_label = window.label(),
                    error = %err,
                    "initial OS display-capture protection failed; sensitive document access will fail closed"
                );
                if setup_display_protection
                    .ensure_sensitive_document_access_allowed()
                    .is_err()
                {
                    ipc::exit_main_window_fullscreen_best_effort(window.app_handle());
                    let _summary = display_protection::handle_display_protection_loss(
                        &setup_state,
                        &setup_display_protection,
                        |snapshot, purge_evt| {
                            let _ = window
                                .app_handle()
                                .emit(EVENT_DISPLAY_PROTECTION_STATUS, snapshot);
                            let _ = window.app_handle().emit(EVENT_SESSION_PURGED, purge_evt);
                        },
                    );
                }
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            // Core IPC (#33)
            ipc::app_status,
            ipc::session_state,
            ipc::login,
            ipc::verify_totp,
            ipc::unlock_vault,
            ipc::refresh_session,
            ipc::logout,
            ipc::lock_session,
            ipc::list_workspace_entries,
            ipc::open_document_session,
            ipc::close_document_session,
            ipc::set_window_fullscreen,
            ipc::approve_window_close,
            // Document sharing (#174)
            ipc::list_document_access,
            ipc::share_document_with_user,
            ipc::revoke_document_access,
            // Workspace browser (#34)
            workspace_browser::discover_workspaces,
            workspace_browser::browse_workspace_tree,
            workspace_browser::switch_workspace,
            workspace_browser::get_workspace_sync_state,
            workspace_browser::stop_workspace_sync_watch,
            // Editor runtime (#36)
            editor_runtime::editor_open_session,
            editor_runtime::editor_health,
            editor_runtime::editor_get_buffer,
            editor_runtime::editor_apply_edit,
            editor_runtime::editor_close_session,
            // Editor in-memory I/O & atomic save/key rotation (#37/#38)
            editor_io::editor_io_open_document,
            editor_io::editor_io_save_document,
            editor_io::editor_io_close_document,
            // View-only renderer (#40/#41)
            viewer::open_view_only_descriptor,
            viewer::fetch_view_only_payload,
            viewer::close_view_only_document,
            // Watermark (#44)
            watermark::get_document_watermark_spec,
            watermark::report_watermark_fail_closed,
            // OS display-capture protection (#46/#47)
            display_protection::get_display_protection_status,
            display_protection::verify_display_protection,
            // OS sandbox & unified security posture (#91)
            sandbox_posture::get_security_posture,
            // Collectives-compatible Markdown wiki (#98)
            markdown_wiki::wiki_create_page,
            markdown_wiki::wiki_create_subpage,
            markdown_wiki::wiki_parse_active_document,
            // Native file upload & blank Office document creation (#176)
            document_create::upload_workspace_files,
            document_create::create_office_document,
            // First-class nested folders & folder/file CRUD (#181)
            workspace_manage::create_workspace_folder,
            workspace_manage::rename_workspace_item,
            workspace_manage::move_workspace_item,
            workspace_manage::delete_workspace_item,
            // Stale-WKEK rotation & account device management (#183 / #184)
            workspace_keys::rotate_workspace_wkek,
            workspace_keys::list_account_devices,
            workspace_keys::revoke_account_device,
            device_pairing::approve_paired_device,
            // Sandboxed LibreOfficeKit WYSIWYG Office bridge (#97)
            lok_bridge::lok_runtime_status,
            lok_bridge::lok_open_document,
            lok_bridge::lok_render_tile,
            lok_bridge::lok_render_part_preview,
            lok_bridge::lok_post_key,
            lok_bridge::lok_post_mouse,
            lok_bridge::lok_post_uno_command,
            lok_bridge::lok_set_part,
            lok_bridge::lok_set_cell_formula,
            lok_bridge::lok_save_document,
            lok_bridge::lok_close_document,
            lok_bridge::lok_set_client_zoom,
            lok_bridge::lok_select_text,
            lok_bridge::lok_reset_selection,
            lok_bridge::lok_poll_events,
            // Encrypted drafts autosave & fail-closed recovery (#189)
            draft_ipc::save_document_draft,
            draft_ipc::list_recoverable_drafts,
            draft_ipc::restore_document_draft,
            draft_ipc::discard_document_draft,
            // Actionable conflict resolution (#193)
            ipc::save_document_as_copy,
            ipc::reload_document_session,
            ipc::force_overwrite_document_session,
            // Zero-knowledge advisory edit leases & presence (#194)
            edit_lease::acquire_document_edit_lease,
            edit_lease::release_document_edit_lease,
            edit_lease::list_workspace_edit_leases,
        ])
        .on_window_event(move |window, event| match event {
            WindowEvent::Focused(true)
            | WindowEvent::Moved(_)
            | WindowEvent::Resized(_)
            | WindowEvent::ScaleFactorChanged { .. } => {
                let (trigger, verification_res) = match event {
                    WindowEvent::Focused(true) => (
                        "window_focused",
                        event_display_protection.protect_window(window, "window_focused"),
                    ),
                    WindowEvent::Moved(_) => (
                        "window_moved",
                        event_display_protection
                            .reverify_window_on_geometry_event(window, "window_moved"),
                    ),
                    WindowEvent::Resized(_) => (
                        "window_resized",
                        event_display_protection
                            .reverify_window_on_geometry_event(window, "window_resized"),
                    ),
                    WindowEvent::ScaleFactorChanged { .. } => (
                        "scale_factor_changed",
                        event_display_protection.protect_window(window, "scale_factor_changed"),
                    ),
                    _ => (
                        "window_lifecycle",
                        event_display_protection.protect_window(window, "window_lifecycle"),
                    ),
                };
                if let Err(err) = verification_res
                    && event_display_protection
                        .ensure_sensitive_document_access_allowed()
                        .is_err()
                {
                    tracing::error!(
                        window_label = window.label(),
                        trigger,
                        error = %err,
                        "OS display-capture re-verification failed; purging active document sessions"
                    );
                    ipc::exit_main_window_fullscreen_best_effort(window.app_handle());
                    let _summary = display_protection::handle_display_protection_loss(
                        &window_state,
                        &event_display_protection,
                        |snapshot, purge_evt| {
                            let _ = window
                                .app_handle()
                                .emit(EVENT_DISPLAY_PROTECTION_STATUS, snapshot);
                            let _ = window.app_handle().emit(EVENT_SESSION_PURGED, purge_evt);
                        },
                    );
                }
            }
            WindowEvent::CloseRequested { api, .. } => {
                if window.label() == "main"
                    && !window_state.is_window_close_approved()
                    && window_state.open_document_session_count() > 0
                    && window.emit(EVENT_WINDOW_CLOSE_REQUESTED, ()).is_ok()
                {
                    api.prevent_close();
                    return;
                }
                let summary = window_state.purge_all_for_window_close();
                let _ = window.emit(
                    EVENT_SESSION_PURGED,
                    SessionPurgeEventDto {
                        reason: "window_close".to_owned(),
                        purged_document_sessions: summary.purged_document_sessions,
                        purged_secret_targets: summary.purged_secret_targets,
                    },
                );
            }
            WindowEvent::Destroyed => {
                let summary = window_state.purge_all_for_window_close();
                event_display_protection.unregister_window(window.label());
                let _ = window.emit(
                    EVENT_SESSION_PURGED,
                    SessionPurgeEventDto {
                        reason: "window_close".to_owned(),
                        purged_document_sessions: summary.purged_document_sessions,
                        purged_secret_targets: summary.purged_secret_targets,
                    },
                );
            }
            _ => {}
        })
        .build(tauri::generate_context!())
        .map_err(|err| DesktopError::Runtime(format!("failed to initialize Tauri runtime: {err}")))
}

/// Launches the Tauri v2 desktop event loop with deterministic `ExitRequested` / `Exit`
/// memory zeroization across all open document sessions and active secrets.
pub fn run_with_state(state: &Arc<DesktopAppState>) -> Result<(), DesktopError> {
    let app = build_app(Arc::clone(state))?;
    let exit_state = Arc::clone(state);

    app.run(move |app_handle, event| {
        if matches!(event, RunEvent::ExitRequested { .. } | RunEvent::Exit) {
            let summary = exit_state.purge_all_for_app_exit();
            let _ = app_handle.emit(
                EVENT_SESSION_PURGED,
                SessionPurgeEventDto {
                    reason: "app_exit".to_owned(),
                    purged_document_sessions: summary.purged_document_sessions,
                    purged_secret_targets: summary.purged_secret_targets,
                },
            );
        }
    });

    // Defense-in-depth purge after event loop returns.
    let _ = state.purge_all_for_app_exit();
    Ok(())
}

#[cfg(not(feature = "custom-protocol"))]
fn warn_if_dev_server_unreachable() {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 5173));
    if std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(250)).is_err() {
        tracing::warn!(
            dev_url = "http://127.0.0.1:5173",
            "veil-desktop is running without `custom-protocol` and no Vite dev server is \
             listening on 127.0.0.1:5173 (the window will stay blank until Vite is started). \
             Run `npm --prefix crates/veil-desktop/ui run dev`, `make desktop-dev`, or launch \
             with default bundled assets (`cargo run -p veil-desktop`)."
        );
    }
}

/// Resolves runtime configuration from `VEIL_*` environment variables and starts
/// the cross-platform Veil desktop shell.
pub fn run() -> Result<(), DesktopError> {
    #[cfg(not(feature = "custom-protocol"))]
    warn_if_dev_server_unreachable();

    let config = DesktopRuntimeConfig::from_env()?;
    let state = Arc::new(DesktopAppState::new(config)?);
    run_with_state(&state)
}

#[cfg(all(test, feature = "custom-protocol"))]
mod bundled_protocol_tests {
    #[test]
    fn custom_protocol_embeds_bundled_frontend_assets() {
        assert!(!tauri::is_dev());
    }
}
