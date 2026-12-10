//! Integration tests for Daybreak Epic #158 / Story #162 storage hardening:
//! - Item 162.2a: `OneDrive` pre-authenticated transfer URL origin allowlist & redirect-disabled client
//! - Item 162.2b: Google Drive error sanitization & `select_canonical_file` conflict recovery without panic
//! - Item 162.3: Bounded HTTP JSON/XML/error bodies, pagination/cycle caps, resumable Drive change yield,
//!   and Nextcloud directory entry budget, snapshot preservation, and mounted-dir anchoring.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::collections::BTreeSet;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post};
use serde_json::json;
use tempfile::tempdir;
use tokio::net::TcpListener;
use veil_storage::{
    BearerToken, BlobAddress, BlobId, BlobStream, GoogleDriveConfig, GoogleDriveRoot,
    GoogleDriveStorageBackend, MAX_GDRIVE_CHANGE_PAGES_PER_POLL, MAX_GDRIVE_LIST_PAGES,
    MAX_GRAPH_PAGINATION_PAGES, MAX_S3_LIST_PAGES, NextcloudSyncBackend, NextcloudSyncConfig,
    OneDriveConfig, OneDriveStorageBackend, S3Credentials, S3StorageBackend, S3StorageConfig,
    StaticBearerTokenProvider, StaticTokenProvider, StorageBackend as _, StorageError, SyncState,
    VersionToken, WorkspaceId, WriteCondition,
};

// ---------------------------------------------------------------------------
// 1. OneDrive Integration Tests (162.2a & 162.3)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn onedrive_rejects_non_allowlisted_preauth_download_upload_and_redirect_urls() {
    #[derive(Clone)]
    struct MockState {
        mode: Arc<std::sync::Mutex<&'static str>>,
        preauth_auth_headers_seen: Arc<AtomicUsize>,
    }

    async fn handler(State(state): State<MockState>, req: Request<Body>) -> Response {
        let path = req.uri().path().to_owned();
        let method = req.method().clone();
        let mode = *state.mode.lock().unwrap();

        if path == "/preauth-redirect" {
            if req
                .headers()
                .contains_key(axum::http::header::AUTHORIZATION)
            {
                state
                    .preauth_auth_headers_seen
                    .fetch_add(1, Ordering::SeqCst);
            }
            return (
                StatusCode::FOUND,
                [(
                    axum::http::header::LOCATION,
                    "https://evil.example.com/after-redirect",
                )],
                "",
            )
                .into_response();
        }

        if path.ends_with("/createUploadSession") && method == axum::http::Method::POST {
            let body = json!({
                "uploadUrl": "https://evil.example.com/upload?tempauth=SECRET_UPLOAD_TOK"
            })
            .to_string();
            return (StatusCode::OK, [("content-type", "application/json")], body).into_response();
        }

        if path.ends_with(":/content") && method == axum::http::Method::GET {
            if mode == "redirect_evil" {
                return (
                    StatusCode::FOUND,
                    [(
                        axum::http::header::LOCATION,
                        "https://evil.example.com/steal?tempauth=SECRET_302_TOK",
                    )],
                    "",
                )
                    .into_response();
            }
            if mode == "preauth_302_chain" {
                let host = req
                    .headers()
                    .get(axum::http::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap();
                return (
                    StatusCode::FOUND,
                    [(
                        axum::http::header::LOCATION,
                        format!("http://{host}/preauth-redirect"),
                    )],
                    "",
                )
                    .into_response();
            }
        }

        if path.contains("blob_a") && method == axum::http::Method::GET {
            if mode == "download_url_evil" {
                let body = json!({
                    "id": "item_1",
                    "name": "blob_a",
                    "size": 10,
                    "eTag": "\"etag1\"",
                    "file": {},
                    "@microsoft.graph.downloadUrl": "https://evil.example.com/steal?tempauth=SECRET_DL_TOK"
                })
                .to_string();
                return (StatusCode::OK, [("content-type", "application/json")], body)
                    .into_response();
            }
            // No direct downloadUrl -> triggers `:/content` 302 path.
            let body = json!({
                "id": "item_1",
                "name": "blob_a",
                "size": 10,
                "eTag": "\"etag1\"",
                "file": {}
            })
            .to_string();
            return (StatusCode::OK, [("content-type", "application/json")], body).into_response();
        }

        // Default folder metadata / mount response
        let body = json!({
            "id": "folder_1",
            "name": "ws_test",
            "folder": {}
        })
        .to_string();
        (StatusCode::OK, [("content-type", "application/json")], body).into_response()
    }

    let state = MockState {
        mode: Arc::new(std::sync::Mutex::new("download_url_evil")),
        preauth_auth_headers_seen: Arc::new(AtomicUsize::new(0)),
    };
    let app = Router::new().fallback(handler).with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = OneDriveConfig::new()
        .with_graph_base_url(format!("http://{addr}/v1.0"))
        .with_allow_insecure_http(true)
        .with_upload_chunk_size(320 * 1024);
    let backend = OneDriveStorageBackend::new(
        cfg,
        Arc::new(StaticBearerTokenProvider::new(
            BearerToken::new("graph-tok").unwrap(),
        )),
    )
    .unwrap();
    let ws = WorkspaceId::new("ws_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();
    let blob_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_a").unwrap());

    // 1. Malicious @microsoft.graph.downloadUrl rejected & query secret redacted.
    let err = backend.get_blob(&blob_addr).await.unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));
    assert!(!err.to_string().contains("SECRET_DL_TOK"));

    // 2. Malicious 302 Location on :/content rejected & query secret redacted.
    *state.mode.lock().unwrap() = "redirect_evil";
    let err = backend.get_blob(&blob_addr).await.unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));
    assert!(!err.to_string().contains("SECRET_302_TOK"));

    // 3. Secondary 302 redirect on preauth endpoint rejected (Policy::none()) & ZERO Auth header sent!
    *state.mode.lock().unwrap() = "preauth_302_chain";
    let err = backend.get_blob(&blob_addr).await.unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));
    assert_eq!(state.preauth_auth_headers_seen.load(Ordering::SeqCst), 0);

    // 4. Malicious uploadUrl from createUploadSession rejected (>4 MiB triggers upload session).
    let large_payload = vec![0x5Au8; 4 * 1024 * 1024 + 16];
    let err = backend
        .put_blob_atomic(
            &blob_addr,
            BlobStream::from_bytes(large_payload),
            WriteCondition::Any,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));
    assert!(!err.to_string().contains("SECRET_UPLOAD_TOK"));

    server.abort();
}

#[tokio::test]
async fn onedrive_rejects_oversized_json_control_and_pagination_responses() {
    let mode = Arc::new(std::sync::Mutex::new("oversized_meta"));
    let mode_clone = Arc::clone(&mode);

    let app = Router::new().fallback(move |req: Request<Body>| {
        let mode = Arc::clone(&mode_clone);
        async move {
            let path = req.uri().path().to_owned();
            let host = req
                .headers()
                .get(axum::http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("127.0.0.1")
                .to_owned();
            let current_mode = *mode.lock().unwrap();

            if path.ends_with("/children") {
                if current_mode == "oversized_children" {
                    // > 2 MiB chunked response
                    let big = format!(r#"{{"value":[{{"name":"{}"}}]}}"#, "a".repeat(2_200_000));
                    return (StatusCode::OK, [("content-type", "application/json")], big)
                        .into_response();
                }
                if current_mode == "self_loop" {
                    let query = req.uri().query().unwrap_or("");
                    let self_url = if query.is_empty() {
                        format!("http://{host}{path}")
                    } else {
                        format!("http://{host}{path}?{query}")
                    };
                    let body = json!({
                        "value": [],
                        "@odata.nextLink": self_url
                    })
                    .to_string();
                    return (StatusCode::OK, [("content-type", "application/json")], body)
                        .into_response();
                }
                if current_mode == "too_many_pages" {
                    let next_n: usize = req
                        .uri()
                        .query()
                        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("page=")))
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0)
                        + 1;
                    let body = json!({
                        "value": [],
                        "@odata.nextLink": format!("http://{host}{path}?page={next_n}")
                    })
                    .to_string();
                    return (StatusCode::OK, [("content-type", "application/json")], body)
                        .into_response();
                }
            }

            if path.contains("blob_big") && current_mode == "oversized_meta" {
                let big = format!(
                    r#"{{"id":"1","name":"blob_big","pad":"{}"}}"#,
                    "x".repeat(300 * 1024)
                );
                return (StatusCode::OK, [("content-type", "application/json")], big)
                    .into_response();
            }

            let body = json!({"id": "folder_1", "name": "ws_01", "folder": {}}).to_string();
            (StatusCode::OK, [("content-type", "application/json")], body).into_response()
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = OneDriveConfig::new()
        .with_graph_base_url(format!("http://{addr}/v1.0"))
        .with_allow_insecure_http(true);
    let backend = OneDriveStorageBackend::new(
        cfg,
        Arc::new(StaticBearerTokenProvider::new(
            BearerToken::new("tok").unwrap(),
        )),
    )
    .unwrap();
    let ws = WorkspaceId::new("ws_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    // Oversized control metadata JSON (> 256 KiB) rejected.
    let err = backend
        .head_blob(&BlobAddress::new(
            ws.clone(),
            BlobId::new("blob_big").unwrap(),
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));

    // Oversized /children page (> 2 MiB) rejected.
    *mode.lock().unwrap() = "oversized_children";
    let err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));

    // Page-1 self-loop rejected immediately.
    *mode.lock().unwrap() = "self_loop";
    let err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(ref m) if m.contains("cyclic")));

    // Exceeding MAX_GRAPH_PAGINATION_PAGES rejected.
    *mode.lock().unwrap() = "too_many_pages";
    let err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(matches!(
        err,
        StorageError::BackendUnavailable(ref m)
            if m.contains(&MAX_GRAPH_PAGINATION_PAGES.to_string())
    ));

    server.abort();
}

// ---------------------------------------------------------------------------
// 2. Google Drive Integration Tests (162.2b & 162.3)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gdrive_sanitizes_errors_handles_empty_conflict_lookup_and_bounds_pagination_and_changes() {
    #[derive(Clone)]
    struct DriveState {
        mode: Arc<std::sync::Mutex<&'static str>>,
        change_pages_served: Arc<AtomicUsize>,
    }

    async fn files_get(
        State(state): State<DriveState>,
        Query(params): Query<std::collections::BTreeMap<String, String>>,
    ) -> Response {
        let mode = *state.mode.lock().unwrap();
        let q = params.get("q").map_or("", String::as_str);

        // Folder lookup for mount ("Veil" or "ws_01")
        if q.contains("mimeType = 'application/vnd.google-apps.folder'") {
            let folder_id = if q.contains("'Veil'") {
                "folder_veil"
            } else {
                "folder_ws_01"
            };
            let folder_name = if q.contains("'Veil'") {
                "Veil"
            } else {
                "ws_01"
            };
            let body = json!({
                "files": [{
                    "id": folder_id,
                    "name": folder_name,
                    "mimeType": "application/vnd.google-apps.folder",
                    "createdTime": "2026-12-09T00:00:00Z",
                    "trashed": false
                }]
            })
            .to_string();
            return (StatusCode::OK, [("content-type", "application/json")], body).into_response();
        }

        match mode {
            "error_403_secret" => {
                let body = json!({
                    "error": {
                        "message": "RAW_GDRIVE_SECRET_MESSAGE_12345",
                        "errors": [{"reason": "insufficientFilePermissions"}]
                    }
                })
                .to_string();
                (
                    StatusCode::FORBIDDEN,
                    [("content-type", "application/json")],
                    body,
                )
                    .into_response()
            }
            "error_500_oversized" => {
                let body = format!("RAW_GDRIVE_SECRET_500_BODY_{}", "E".repeat(128 * 1024));
                (StatusCode::INTERNAL_SERVER_ERROR, body).into_response()
            }
            "list_oversized_json" => {
                let body = format!(
                    r#"{{"files":[{{"id":"1","name":"{}"}}]}}"#,
                    "a".repeat(2_200_000)
                );
                (StatusCode::OK, [("content-type", "application/json")], body).into_response()
            }
            "list_too_many_pages" => {
                let next_n: usize = params
                    .get("pageToken")
                    .and_then(|t| t.strip_prefix("tok_"))
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0)
                    + 1;
                let body = json!({
                    "files": [],
                    "nextPageToken": format!("tok_{next_n}")
                })
                .to_string();
                (StatusCode::OK, [("content-type", "application/json")], body).into_response()
            }
            "conflict_empty_lookup" => {
                // Return empty list on lookup (simulating concurrent delete right before 412!).
                let body = json!({ "files": [] }).to_string();
                (StatusCode::OK, [("content-type", "application/json")], body).into_response()
            }
            _ => {
                let body = json!({
                    "files": [{
                        "id": "file_1",
                        "name": "blob_conflict",
                        "size": "4",
                        "headRevisionId": "rev_1",
                        "createdTime": "2026-12-09T00:00:00Z",
                        "trashed": false,
                        "parents": ["folder_ws_01"]
                    }]
                })
                .to_string();
                (StatusCode::OK, [("content-type", "application/json")], body).into_response()
            }
        }
    }

    async fn file_delete_handler(State(state): State<DriveState>) -> Response {
        // Simulate concurrent deletion right before 412 Precondition Failed:
        // switch mode so the follow-up `best_effort_current_version` lookup returns `{"files": []}`.
        *state.mode.lock().unwrap() = "conflict_empty_lookup";
        (StatusCode::PRECONDITION_FAILED, "").into_response()
    }

    async fn start_page_token() -> Response {
        let body = json!({"startPageToken": "chg_1"}).to_string();
        (StatusCode::OK, [("content-type", "application/json")], body).into_response()
    }

    async fn changes_list(
        State(state): State<DriveState>,
        Query(params): Query<std::collections::BTreeMap<String, String>>,
    ) -> Response {
        let cur: usize = params
            .get("pageToken")
            .and_then(|t| t.strip_prefix("chg_"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        state.change_pages_served.fetch_add(1, Ordering::SeqCst);
        let blob_name = format!("blob_chg_{cur:02}");
        let change = json!({
            "changeType": "file",
            "removed": false,
            "fileId": format!("fid_{cur}"),
            "file": {
                "id": format!("fid_{cur}"),
                "name": blob_name,
                "size": "16",
                "headRevisionId": format!("rev_{cur}"),
                "createdTime": "2026-12-09T00:00:00Z",
                "trashed": false,
                "parents": ["folder_ws_01"]
            }
        });
        let total_pages = MAX_GDRIVE_CHANGE_PAGES_PER_POLL + 5;
        let body = if cur < total_pages {
            json!({
                "nextPageToken": format!("chg_{}", cur + 1),
                "changes": [change]
            })
        } else {
            json!({
                "newStartPageToken": format!("chg_done_{}", total_pages + 1),
                "changes": [change]
            })
        };
        (
            StatusCode::OK,
            [("content-type", "application/json")],
            body.to_string(),
        )
            .into_response()
    }

    let state = DriveState {
        mode: Arc::new(std::sync::Mutex::new("normal")),
        change_pages_served: Arc::new(AtomicUsize::new(0)),
    };
    let app = Router::new()
        .route("/drive/v3/files", get(files_get))
        .route(
            "/drive/v3/files/{id}",
            axum::routing::delete(file_delete_handler),
        )
        .route("/drive/v3/changes/startPageToken", get(start_page_token))
        .route("/drive/v3/changes", get(changes_list))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = GoogleDriveConfig::new(GoogleDriveRoot::DriveFolder {
        folder_name: "Veil".to_owned(),
    })
    .with_api_base_url(format!("http://{addr}/drive/v3"))
    .with_upload_base_url(format!("http://{addr}/upload/drive/v3"))
    .with_allow_insecure_http(true)
    .with_max_rate_limit_retries(0)
    .with_watch_poll_interval(Duration::from_millis(50));

    let backend =
        GoogleDriveStorageBackend::new(cfg, Arc::new(StaticTokenProvider::new("drive-tok")))
            .unwrap();
    let ws = WorkspaceId::new("ws_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    // 1. 403 error never leaks raw provider message!
    *state.mode.lock().unwrap() = "error_403_secret";
    let err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));
    assert!(!err.to_string().contains("RAW_GDRIVE_SECRET_MESSAGE_12345"));
    assert!(err.to_string().contains("insufficient permissions"));

    // 2. Oversized 500 error body (>64 KiB) falls back cleanly without leaking body!
    *state.mode.lock().unwrap() = "error_500_oversized";
    let err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));
    assert!(!err.to_string().contains("RAW_GDRIVE_SECRET_500_BODY"));

    // 3. Oversized files.list JSON (>2 MiB) rejected.
    *state.mode.lock().unwrap() = "list_oversized_json";
    let err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));

    // 4. Exceeding MAX_GDRIVE_LIST_PAGES fails closed.
    *state.mode.lock().unwrap() = "list_too_many_pages";
    let err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(matches!(
        err,
        StorageError::BackendUnavailable(ref m) if m.contains(&MAX_GDRIVE_LIST_PAGES.to_string())
    ));

    // 5. Conflict recovery on 412 with empty follow-up lookup returns StorageError::Conflict { actual: None } without panic!
    *state.mode.lock().unwrap() = "normal";
    let blob_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_conflict").unwrap());
    let expected = VersionToken::new("rev_1").unwrap();
    let err = backend
        .delete_blob(&blob_addr, Some(&expected))
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::Conflict { actual: None, .. }));

    // 6. Resumable changes.list yield across 21 pages (> MAX_GDRIVE_CHANGE_PAGES_PER_POLL = 16):
    //    watcher yields at page 16 with saved cursor and resumes seamlessly on the next poll tick!
    *state.mode.lock().unwrap() = "normal";
    let mut events = backend.watch_sync_state(&ws).await.unwrap();
    let expected_total = MAX_GDRIVE_CHANGE_PAGES_PER_POLL + 5;
    let mut seen_blobs = BTreeSet::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while seen_blobs.len() < expected_total && tokio::time::Instant::now() < deadline {
        if let Ok(Some(Ok(evt))) =
            tokio::time::timeout(Duration::from_millis(500), events.next_event()).await
        {
            assert!(
                !matches!(evt.state, SyncState::Error(_)),
                "resumable change-watcher yield must not emit SyncState::Error: {evt:?}"
            );
            if let Some(bid) = evt.blob_id
                && bid.as_str().starts_with("blob_chg_")
            {
                seen_blobs.insert(bid.as_str().to_owned());
            }
        }
    }
    assert_eq!(seen_blobs.len(), expected_total);

    server.abort();
}

// ---------------------------------------------------------------------------
// 3. S3 Integration Tests (162.3)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn s3_rejects_oversized_xml_and_cyclic_or_excessive_pagination() {
    async fn s3_handler(
        State(mode): State<Arc<std::sync::Mutex<&'static str>>>,
        Query(params): Query<std::collections::BTreeMap<String, String>>,
        _headers: HeaderMap,
    ) -> Response {
        let current = *mode.lock().unwrap();
        if params.contains_key("uploads") {
            let big = format!(
                "<InitiateMultipartUploadResult><UploadId>{}</UploadId></InitiateMultipartUploadResult>",
                "u".repeat(300 * 1024)
            );
            return (StatusCode::OK, [("content-type", "application/xml")], big).into_response();
        }
        match current {
            "oversized_list" => {
                let big = format!(
                    "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>{}</Key></Contents></ListBucketResult>",
                    "k".repeat(2_200_000)
                );
                (StatusCode::OK, [("content-type", "application/xml")], big).into_response()
            }
            "oversized_500" => {
                let big = "E".repeat(128 * 1024);
                (StatusCode::INTERNAL_SERVER_ERROR, big).into_response()
            }
            "cyclic_token" => {
                let body = "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>stuck_tok</NextContinuationToken></ListBucketResult>";
                (StatusCode::OK, [("content-type", "application/xml")], body).into_response()
            }
            "too_many_pages" => {
                let n: usize = params
                    .get("continuation-token")
                    .and_then(|t| t.strip_prefix("p_"))
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0)
                    + 1;
                let body = format!(
                    "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>p_{n}</NextContinuationToken></ListBucketResult>"
                );
                (StatusCode::OK, [("content-type", "application/xml")], body).into_response()
            }
            _ => (
                StatusCode::OK,
                [("content-type", "application/xml")],
                "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
            )
                .into_response(),
        }
    }

    let mode = Arc::new(std::sync::Mutex::new("empty"));
    let mode_clone = Arc::clone(&mode);

    let app = Router::new()
        .route("/veil-bucket", get(s3_handler))
        .route("/veil-bucket/{*key}", post(s3_handler).get(s3_handler))
        .with_state(mode_clone);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = S3StorageConfig::new(
        format!("http://{addr}"),
        "veil-bucket",
        "us-east-1",
        S3Credentials::new("AKIA_TEST", "SECRET_TEST"),
    )
    .with_allow_insecure_http(true)
    .with_force_path_style(true)
    .with_multipart_part_size(5 * 1024 * 1024);
    let backend = S3StorageBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_01").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    // Oversized ListObjectsV2 XML (>2 MiB) rejected.
    *mode.lock().unwrap() = "oversized_list";
    let err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));

    // Oversized 500 error body (>64 KiB) returns clean HTTP 500 BackendUnavailable.
    *mode.lock().unwrap() = "oversized_500";
    let err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(ref m) if m.contains("500")));

    // Cyclic NextContinuationToken rejected immediately.
    *mode.lock().unwrap() = "cyclic_token";
    let err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(ref m) if m.contains("cyclic")));

    // Exceeding MAX_S3_LIST_PAGES rejected.
    *mode.lock().unwrap() = "too_many_pages";
    let err = backend.list_blobs(&ws).await.unwrap_err();
    assert!(matches!(
        err,
        StorageError::BackendUnavailable(ref m) if m.contains(&MAX_S3_LIST_PAGES.to_string())
    ));

    // Oversized CreateMultipartUpload XML (>256 KiB) rejected.
    let big_blob = vec![0x11u8; 5 * 1024 * 1024 + 16];
    let err = backend
        .put_blob_atomic(
            &BlobAddress::new(ws.clone(), BlobId::new("blob_mp").unwrap()),
            BlobStream::from_bytes(big_blob),
            WriteCondition::Any,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::BackendUnavailable(_)));

    server.abort();
}

// ---------------------------------------------------------------------------
// 4. Nextcloud Local Sync Integration Tests (162.3)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nextcloud_reconcile_enforces_dir_entry_budget_and_preserves_last_complete_snapshot() {
    let tmp = tempdir().unwrap();
    let cfg = NextcloudSyncConfig::from_nextcloud_root(tmp.path())
        .with_max_dir_entries(8)
        .with_watch_interval(Duration::from_secs(60));
    let backend = NextcloudSyncBackend::new(cfg).unwrap();
    let ws = WorkspaceId::new("ws_budget").unwrap();
    backend.mount_workspace(&ws).await.unwrap();

    for name in ["blob_01", "blob_02", "blob_03"] {
        let addr = BlobAddress::new(ws.clone(), BlobId::new(name).unwrap());
        backend
            .put_blob_atomic(
                &addr,
                BlobStream::from_bytes(b"ciphertext".to_vec()),
                WriteCondition::IfNotExists,
            )
            .await
            .unwrap();
    }
    let _ = backend.reconcile_workspace(&ws).unwrap();
    assert_eq!(backend.list_blobs(&ws).await.unwrap().len(), 3);

    // Drop 10 extra stray files exceeding max_dir_entries = 8.
    let ws_dir = backend.workspace_dir(&ws).unwrap();
    for i in 0..10 {
        fs::write(ws_dir.join(format!("junk_{i}.tmp")), b"junk").unwrap();
    }

    let events = backend.reconcile_workspace(&ws).unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e.state, SyncState::Error(ref m) if m.contains("budget"))),
        "expected SyncState::Error mentioning budget, got {events:?}"
    );
    // No phantom deletion events for the 3 original blobs!
    assert!(
        !events.iter().any(|e| e.blob_id.is_some()),
        "budget failure must not emit phantom per-blob deletions: {events:?}"
    );
    assert!(matches!(
        backend.list_blobs(&ws).await,
        Err(StorageError::BackendUnavailable(_))
    ));

    // Remove junk files -> next reconcile recovers to Synced and preserves all 3 blobs with zero churn!
    for i in 0..10 {
        fs::remove_file(ws_dir.join(format!("junk_{i}.tmp"))).unwrap();
    }
    let recovery = backend.reconcile_workspace(&ws).unwrap();
    assert!(recovery.iter().any(|e| e.state == SyncState::Synced));
    assert!(
        !recovery.iter().any(|e| e.blob_id.is_some()),
        "recovery after preserving snapshot must not re-emit unchanged blobs as added/deleted: {recovery:?}"
    );
    assert_eq!(backend.list_blobs(&ws).await.unwrap().len(), 3);
}

#[cfg(unix)]
#[tokio::test]
async fn nextcloud_anchors_mounted_dir_and_rejects_symlinks_on_mount_read_stage_rename_delete() {
    use std::os::unix::fs::symlink;

    let tmp = tempdir().unwrap();
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let sentinel = outside.join("blob_sentinel");
    fs::write(&sentinel, b"SENSITIVE_OUTSIDE_FILE").unwrap();

    let nc_root = tmp.path().join("nextcloud");
    let veil_root = nc_root.join("Veil");
    fs::create_dir_all(&veil_root).unwrap();

    // 1. Mount targeting a symlinked workspace directory is rejected!
    let ws_bad = WorkspaceId::new("ws_symlink").unwrap();
    symlink(&outside, veil_root.join(ws_bad.as_str())).unwrap();
    let backend = NextcloudSyncBackend::new(
        NextcloudSyncConfig::from_nextcloud_root(&nc_root)
            .with_watch_interval(Duration::from_secs(60)),
    )
    .unwrap();
    assert!(matches!(
        backend.mount_workspace(&ws_bad).await,
        Err(StorageError::Io(_))
    ));

    // 2. Mount legitimate workspace, then test symlink blob rejection on get/put/delete.
    let ws = WorkspaceId::new("ws_anchor").unwrap();
    backend.mount_workspace(&ws).await.unwrap();
    let ws_dir = backend.workspace_dir(&ws).unwrap();

    let symlink_blob_id = BlobId::new("blob_link").unwrap();
    let symlink_blob_addr = BlobAddress::new(ws.clone(), symlink_blob_id.clone());
    symlink(&sentinel, ws_dir.join(symlink_blob_id.as_str())).unwrap();

    assert!(matches!(
        backend.get_blob(&symlink_blob_addr).await,
        Err(StorageError::Io(_))
    ));
    assert!(matches!(
        backend
            .put_blob_atomic(
                &symlink_blob_addr,
                BlobStream::from_bytes(b"overwrite".to_vec()),
                WriteCondition::Any,
            )
            .await,
        Err(StorageError::Io(_))
    ));
    assert!(matches!(
        backend.delete_blob(&symlink_blob_addr, None).await,
        Err(StorageError::Io(_))
    ));
    assert_eq!(fs::read(&sentinel).unwrap(), b"SENSITIVE_OUTSIDE_FILE");

    // 3. Replace coexisting .nextcloud placeholder with symlink -> put/delete never unlink it!
    let real_blob_id = BlobId::new("blob_real").unwrap();
    let real_addr = BlobAddress::new(ws.clone(), real_blob_id.clone());
    let vfs_link = ws_dir.join(format!("{}.nextcloud", real_blob_id.as_str()));
    symlink(&sentinel, &vfs_link).unwrap();
    backend
        .put_blob_atomic(
            &real_addr,
            BlobStream::from_bytes(b"real_data".to_vec()),
            WriteCondition::Any,
        )
        .await
        .unwrap();
    assert!(
        fs::symlink_metadata(&vfs_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    backend.delete_blob(&real_addr, None).await.unwrap();
    assert!(
        fs::symlink_metadata(&vfs_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"SENSITIVE_OUTSIDE_FILE");

    // 4. Swap mounted workspace directory itself for a symlink -> all ops fail without touching outside!
    fs::remove_dir_all(&ws_dir).unwrap();
    symlink(&outside, &ws_dir).unwrap();

    let outside_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_sentinel").unwrap());
    assert!(matches!(
        backend.get_blob(&outside_addr).await,
        Err(StorageError::Io(_))
    ));
    assert!(matches!(
        backend
            .put_blob_atomic(
                &real_addr,
                BlobStream::from_bytes(b"escape".to_vec()),
                WriteCondition::Any,
            )
            .await,
        Err(StorageError::Io(_))
    ));
    assert!(matches!(
        backend.delete_blob(&outside_addr, None).await,
        Err(StorageError::Io(_))
    ));
    assert!(matches!(
        backend.list_blobs(&ws).await,
        Err(StorageError::Io(_))
    ));
    let evts = backend.reconcile_workspace(&ws).unwrap();
    assert!(evts.iter().any(|e| matches!(e.state, SyncState::Error(_))));
    assert_eq!(fs::read(&sentinel).unwrap(), b"SENSITIVE_OUTSIDE_FILE");
    assert!(!outside.join(real_blob_id.as_str()).exists());
}
