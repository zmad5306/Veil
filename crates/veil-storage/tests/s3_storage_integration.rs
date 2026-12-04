//! End-to-end integration tests for [`S3StorageBackend`] against an in-process
//! S3-compatible mock HTTP server (HLR §2, §4, §6; Story #28).
//!
//! Runs 100% offline and deterministically across Linux, macOS, and Windows with
//! zero external Docker dependencies while exercising:
//! - AWS Signature Version 4 (`AWS4-HMAC-SHA256`) verification (including `x-amz-content-sha256`
//!   and temporary STS `x-amz-security-token`).
//! - Strict workspace mount isolation (unmounted workspaces are never queried, listed, or watched).
//! - Zero-knowledge blind blob invariants (`<workspace-id>/<blob-id>` keys,
//!   `Content-Type: application/octet-stream`, zero `x-amz-meta-*` or filename headers).
//! - Streaming GET and streaming multipart PUT (≥ 5 MiB part size) with deterministic
//!   `AbortMultipartUpload` cleanup on mid-stream, server, and precondition failures.
//! - ETag-based optimistic concurrency (`If-None-Match: *`, `If-Match`, conditional `delete_blob`,
//!   and `412 Precondition Failed` / `409 Conflict` / `404 Not Found` error mapping).
//! - Paginated `ListObjectsV2`, `HeadObject`, and continuous `watch_sync_state` polling
//!   (including remote updates, deletions, outage/error transitions, and recovery).

#![forbid(unsafe_code)]

use core::fmt::Write as _;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, ETAG, HOST, IF_MATCH, IF_NONE_MATCH, LAST_MODIFIED,
};
use axum::http::response::Builder as ResponseBuilder;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::stream;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::timeout;
use veil_storage::{
    BLOB_CONTENT_TYPE, BlobAddress, BlobId, BlobStream, MIN_S3_MULTIPART_PART_SIZE, S3Credentials,
    S3StorageBackend, S3StorageConfig, StorageBackend, StorageError, SyncEvent, SyncEventStream,
    VersionToken, WorkspaceId, WriteCondition,
};

const TEST_BUCKET: &str = "veil-test-bucket";
const TEST_REGION: &str = "us-east-1";
const TEST_ACCESS_KEY: &str = "AKIAVEILTEST00000001";
const TEST_SECRET_KEY: &str = "veil-test-secret-access-key-0123456789abcdef";

#[derive(Debug, Clone)]
struct StoredObject {
    data: Vec<u8>,
    etag: String,
    content_type: String,
    last_modified: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct ActiveMultipart {
    key: String,
    content_type: String,
    parts: BTreeMap<u32, (Vec<u8>, String)>,
}

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    query: String,
    headers: BTreeMap<String, String>,
}

struct MockS3State {
    bucket: String,
    region: String,
    access_key: String,
    secret_key: String,
    expected_session_token: Option<String>,
    objects: BTreeMap<String, StoredObject>,
    uploads: BTreeMap<String, ActiveMultipart>,
    next_upload_seq: u64,
    aborted_uploads: usize,
    completed_multipart_uploads: usize,
    requests: Vec<RecordedRequest>,
    list_page_size: usize,
    conflict_status: StatusCode,
    aws_404_on_if_match_missing: bool,
    fail_upload_part_number: Option<u32>,
    force_status: Option<StatusCode>,
    mutate_key_on_next_delete: Option<String>,
    insert_key_on_next_complete: Option<String>,
    delete_key_on_next_complete: Option<String>,
    stream_get_slow_chunks: Option<(usize, Duration)>,
    delay_next_head: Option<Duration>,
    next_list_barrier: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
}

#[derive(Clone)]
struct MockS3Handle {
    endpoint: String,
    state: Arc<Mutex<MockS3State>>,
    shutdown_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    sigv4_verified_count: Arc<AtomicUsize>,
}

impl MockS3Handle {
    async fn start() -> Result<Self, std::io::Error> {
        Self::start_with_session_token(None).await
    }

    async fn start_with_session_token(
        expected_session_token: Option<String>,
    ) -> Result<Self, std::io::Error> {
        let state = Arc::new(Mutex::new(MockS3State {
            bucket: TEST_BUCKET.to_owned(),
            region: TEST_REGION.to_owned(),
            access_key: TEST_ACCESS_KEY.to_owned(),
            secret_key: TEST_SECRET_KEY.to_owned(),
            expected_session_token,
            objects: BTreeMap::new(),
            uploads: BTreeMap::new(),
            next_upload_seq: 1,
            aborted_uploads: 0,
            completed_multipart_uploads: 0,
            requests: Vec::new(),
            list_page_size: 1_000,
            conflict_status: StatusCode::PRECONDITION_FAILED,
            aws_404_on_if_match_missing: false,
            fail_upload_part_number: None,
            force_status: None,
            mutate_key_on_next_delete: None,
            insert_key_on_next_complete: None,
            delete_key_on_next_complete: None,
            stream_get_slow_chunks: None,
            delay_next_head: None,
            next_list_barrier: None,
        }));
        let sigv4_verified_count = Arc::new(AtomicUsize::new(0));

        let app = Router::new()
            .fallback(handle_s3_request)
            .with_state((Arc::clone(&state), Arc::clone(&sigv4_verified_count)));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr: SocketAddr = listener.local_addr()?;
        let (tx, rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            let server = axum::serve(listener, app).with_graceful_shutdown(async {
                let _ = rx.await;
            });
            let _ = server.await;
        });

        Ok(Self {
            endpoint: format!("http://{addr}"),
            state,
            shutdown_tx: Arc::new(Mutex::new(Some(tx))),
            sigv4_verified_count,
        })
    }

    fn config(&self) -> S3StorageConfig {
        let creds = S3Credentials::new(TEST_ACCESS_KEY, TEST_SECRET_KEY);
        S3StorageConfig::new(&self.endpoint, TEST_BUCKET, TEST_REGION, creds)
            .with_force_path_style(true)
            .with_allow_insecure_http(true)
            .with_watch_interval(Duration::from_millis(25))
            .with_multipart_part_size(MIN_S3_MULTIPART_PART_SIZE)
    }

    fn backend(&self) -> Result<S3StorageBackend, StorageError> {
        S3StorageBackend::new(self.config())
    }

    fn put_remote_raw(&self, key: &str, data: Vec<u8>) -> String {
        let etag = compute_single_etag(&data);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.objects.insert(
            key.to_owned(),
            StoredObject {
                data,
                etag: etag.clone(),
                content_type: BLOB_CONTENT_TYPE.to_owned(),
                last_modified: Utc::now(),
            },
        );
        etag.trim_matches('"').to_owned()
    }

    fn delete_remote_raw(&self, key: &str) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = guard.objects.remove(key);
    }

    fn set_list_page_size(&self, size: usize) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .list_page_size = size;
    }

    fn set_conflict_status(&self, status: StatusCode) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .conflict_status = status;
    }

    fn set_aws_404_on_if_match_missing(&self, enabled: bool) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .aws_404_on_if_match_missing = enabled;
    }

    fn set_fail_upload_part_number(&self, part_number: Option<u32>) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fail_upload_part_number = part_number;
    }

    fn set_force_status(&self, status: Option<StatusCode>) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .force_status = status;
    }

    fn arm_mutate_on_next_delete(&self, key: &str) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mutate_key_on_next_delete = Some(key.to_owned());
    }

    fn arm_insert_on_next_complete(&self, key: &str) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert_key_on_next_complete = Some(key.to_owned());
    }

    fn arm_delete_on_next_complete(&self, key: &str) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .delete_key_on_next_complete = Some(key.to_owned());
    }

    fn set_stream_get_slow_chunks(&self, cfg: Option<(usize, Duration)>) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stream_get_slow_chunks = cfg;
    }

    fn arm_delay_next_head(&self, delay: Duration) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .delay_next_head = Some(delay);
    }

    fn arm_next_list_barrier(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .next_list_barrier = Some((entered_tx, release_rx));
        (entered_rx, release_tx)
    }

    fn active_uploads(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .uploads
            .len()
    }

    fn aborted_uploads(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .aborted_uploads
    }

    fn completed_multipart_uploads(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .completed_multipart_uploads
    }

    fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .requests
            .clone()
    }

    fn clear_recorded_requests(&self) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .requests
            .clear();
    }

    fn sigv4_verified(&self) -> usize {
        self.sigv4_verified_count.load(Ordering::SeqCst)
    }

    fn shutdown(&self) {
        if let Some(tx) = self
            .shutdown_tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = tx.send(());
        }
    }
}

fn finalize_response(builder: ResponseBuilder, body: Body) -> Response {
    builder.body(body).unwrap_or_else(|_| {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        resp
    })
}

async fn handle_s3_request(
    State((state, sigv4_count)): State<(Arc<Mutex<MockS3State>>, Arc<AtomicUsize>)>,
    req: Request<Body>,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let raw_query = req.uri().query().unwrap_or("").to_owned();
    let headers = req.headers().clone();

    let Ok(body) = to_bytes(req.into_body(), 64 * 1024 * 1024).await else {
        return xml_error(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "failed reading body",
        );
    };

    let mut header_map = BTreeMap::new();
    for (name, value) in &headers {
        if let Ok(v) = value.to_str() {
            header_map.insert(name.as_str().to_ascii_lowercase(), v.to_owned());
        }
    }

    let head_delay = {
        let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.requests.push(RecordedRequest {
            method: method.as_str().to_owned(),
            path: path.clone(),
            query: raw_query.clone(),
            headers: header_map,
        });

        if let Some(forced) = guard.force_status {
            return xml_error(forced, "ServiceUnavailable", "injected outage");
        }

        if let Err((code, msg)) = verify_sigv4(
            &method,
            &path,
            &raw_query,
            &headers,
            &body,
            &guard.access_key,
            &guard.secret_key,
            &guard.region,
            guard.expected_session_token.as_deref(),
        ) {
            return xml_error(StatusCode::FORBIDDEN, code, msg);
        }

        if method == Method::HEAD {
            guard.delay_next_head.take()
        } else {
            None
        }
    };
    sigv4_count.fetch_add(1, Ordering::SeqCst);

    if let Some(delay) = head_delay {
        tokio::time::sleep(delay).await;
    }

    let query_params = parse_query_params(&raw_query);
    let is_list_v2 =
        method == Method::GET && query_params.get("list-type").map(String::as_str) == Some("2");

    let (response, list_barrier) = {
        let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
        let resp =
            dispatch_s3_operation(&mut guard, &method, &path, &query_params, &headers, &body);
        let barrier = if is_list_v2 {
            guard.next_list_barrier.take()
        } else {
            None
        };
        (resp, barrier)
    };

    if let Some((entered_tx, release_rx)) = list_barrier {
        let _ = entered_tx.send(());
        let _ = release_rx.await;
    }

    response
}

fn dispatch_s3_operation(
    guard: &mut MockS3State,
    method: &Method,
    path: &str,
    query_params: &BTreeMap<String, String>,
    headers: &HeaderMap,
    body: &[u8],
) -> Response {
    let bucket_prefix = format!("/{}", guard.bucket);
    if path == bucket_prefix || path == format!("{bucket_prefix}/") {
        if *method == Method::GET && query_params.get("list-type").map(String::as_str) == Some("2")
        {
            return handle_list_objects_v2(guard, query_params);
        }
        return xml_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "MethodNotAllowed",
            "unsupported bucket operation",
        );
    }

    let Some(key_encoded) = path.strip_prefix(&format!("{bucket_prefix}/")) else {
        return xml_error(StatusCode::NOT_FOUND, "NoSuchBucket", "bucket not found");
    };
    let key = percent_decode(key_encoded);

    match *method {
        Method::HEAD => handle_head_object(guard, &key),
        Method::GET => handle_get_object(guard, &key),
        Method::PUT => {
            if let (Some(part_str), Some(upload_id)) =
                (query_params.get("partNumber"), query_params.get("uploadId"))
            {
                let Ok(part_number) = part_str.parse::<u32>() else {
                    return xml_error(
                        StatusCode::BAD_REQUEST,
                        "InvalidArgument",
                        "invalid partNumber",
                    );
                };
                handle_upload_part(guard, &key, upload_id, part_number, body.to_vec())
            } else {
                handle_put_object(guard, &key, headers, body.to_vec())
            }
        }
        Method::POST => {
            if query_params.contains_key("uploads") {
                handle_create_multipart(guard, &key, headers)
            } else if let Some(upload_id) = query_params.get("uploadId") {
                handle_complete_multipart(guard, &key, upload_id, headers, body)
            } else {
                xml_error(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    "unsupported POST",
                )
            }
        }
        Method::DELETE => {
            if let Some(upload_id) = query_params.get("uploadId") {
                handle_abort_multipart(guard, &key, upload_id)
            } else {
                handle_delete_object(guard, &key, headers)
            }
        }
        _ => xml_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "MethodNotAllowed",
            "unsupported HTTP method",
        ),
    }
}

fn handle_list_objects_v2(state: &MockS3State, query: &BTreeMap<String, String>) -> Response {
    let prefix = query.get("prefix").map_or("", String::as_str);
    let start_offset: usize = query
        .get("continuation-token")
        .and_then(|t| t.strip_prefix("page-"))
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(0);

    let matching: Vec<(&String, &StoredObject)> = state
        .objects
        .iter()
        .filter(|(k, _)| k.starts_with(prefix))
        .collect();

    let page_size = state.list_page_size.max(1);
    let end = (start_offset + page_size).min(matching.len());
    let is_truncated = end < matching.len();
    let page_slice = if start_offset < matching.len() {
        &matching[start_offset..end]
    } else {
        &[]
    };

    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
    );
    let _ = write!(xml, "<Name>{}</Name>", state.bucket);
    let _ = write!(xml, "<Prefix>{prefix}</Prefix>");
    let _ = write!(xml, "<IsTruncated>{is_truncated}</IsTruncated>");
    if is_truncated {
        let _ = write!(
            xml,
            "<NextContinuationToken>page-{end}</NextContinuationToken>"
        );
    }
    for (key, obj) in page_slice {
        xml.push_str("<Contents>");
        let _ = write!(xml, "<Key>{key}</Key>");
        let _ = write!(
            xml,
            "<LastModified>{}</LastModified>",
            obj.last_modified.format("%Y-%m-%dT%H:%M:%S%.3fZ")
        );
        let _ = write!(xml, "<ETag>{}</ETag>", obj.etag.replace('"', "&quot;"));
        let _ = write!(xml, "<Size>{}</Size>", obj.data.len());
        xml.push_str("</Contents>");
    }
    xml.push_str("</ListBucketResult>");

    finalize_response(
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/xml"),
        Body::from(xml),
    )
}

fn handle_head_object(state: &MockS3State, key: &str) -> Response {
    let Some(obj) = state.objects.get(key) else {
        return finalize_response(
            Response::builder().status(StatusCode::NOT_FOUND),
            Body::empty(),
        );
    };
    finalize_response(
        Response::builder()
            .status(StatusCode::OK)
            .header(ETAG, &obj.etag)
            .header(CONTENT_LENGTH, obj.data.len().to_string())
            .header(CONTENT_TYPE, &obj.content_type)
            .header(LAST_MODIFIED, format_http_date(obj.last_modified)),
        Body::empty(),
    )
}

fn handle_get_object(state: &MockS3State, key: &str) -> Response {
    let Some(obj) = state.objects.get(key) else {
        return xml_error(StatusCode::NOT_FOUND, "NoSuchKey", "key does not exist");
    };
    let body = if let Some((chunk_size, delay)) = state.stream_get_slow_chunks {
        let chunks: Vec<Bytes> = obj
            .data
            .chunks(chunk_size.max(1))
            .map(Bytes::copy_from_slice)
            .collect();
        let slow_stream = stream::unfold(
            (chunks.into_iter(), delay),
            |(mut iter, delay)| async move {
                let chunk = iter.next()?;
                tokio::time::sleep(delay).await;
                Some((Ok::<Bytes, std::io::Error>(chunk), (iter, delay)))
            },
        );
        Body::from_stream(slow_stream)
    } else {
        Body::from(obj.data.clone())
    };
    finalize_response(
        Response::builder()
            .status(StatusCode::OK)
            .header(ETAG, &obj.etag)
            .header(CONTENT_LENGTH, obj.data.len().to_string())
            .header(CONTENT_TYPE, &obj.content_type)
            .header(LAST_MODIFIED, format_http_date(obj.last_modified)),
        body,
    )
}

fn handle_put_object(
    state: &mut MockS3State,
    key: &str,
    headers: &HeaderMap,
    data: Vec<u8>,
) -> Response {
    if let Some(resp) = check_preconditions(state, key, headers) {
        return resp;
    }

    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or(BLOB_CONTENT_TYPE)
        .to_owned();
    let etag = compute_single_etag(&data);
    let now = Utc::now();

    state.objects.insert(
        key.to_owned(),
        StoredObject {
            data,
            etag: etag.clone(),
            content_type,
            last_modified: now,
        },
    );

    finalize_response(
        Response::builder()
            .status(StatusCode::OK)
            .header(ETAG, etag)
            .header(LAST_MODIFIED, format_http_date(now)),
        Body::empty(),
    )
}

fn handle_create_multipart(state: &mut MockS3State, key: &str, headers: &HeaderMap) -> Response {
    let upload_id = format!("upload-{}", state.next_upload_seq);
    state.next_upload_seq += 1;

    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or(BLOB_CONTENT_TYPE)
        .to_owned();

    state.uploads.insert(
        upload_id.clone(),
        ActiveMultipart {
            key: key.to_owned(),
            content_type,
            parts: BTreeMap::new(),
        },
    );

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Bucket>{}</Bucket><Key>{key}</Key><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>"#,
        state.bucket
    );
    finalize_response(
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/xml"),
        Body::from(xml),
    )
}

fn handle_upload_part(
    state: &mut MockS3State,
    key: &str,
    upload_id: &str,
    part_number: u32,
    data: Vec<u8>,
) -> Response {
    if state.fail_upload_part_number == Some(part_number) {
        return xml_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            "injected upload-part failure",
        );
    }

    let Some(upload) = state.uploads.get_mut(upload_id) else {
        return xml_error(StatusCode::NOT_FOUND, "NoSuchUpload", "upload not found");
    };
    if upload.key != key {
        return xml_error(StatusCode::BAD_REQUEST, "InvalidArgument", "key mismatch");
    }

    let etag = compute_single_etag(&data);
    upload.parts.insert(part_number, (data, etag.clone()));

    finalize_response(
        Response::builder()
            .status(StatusCode::OK)
            .header(ETAG, etag),
        Body::empty(),
    )
}

fn handle_complete_multipart(
    state: &mut MockS3State,
    key: &str,
    upload_id: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Response {
    if state.insert_key_on_next_complete.as_deref() == Some(key) {
        state.insert_key_on_next_complete = None;
        let raced = b"raced-before-complete".to_vec();
        let etag = compute_single_etag(&raced);
        state.objects.insert(
            key.to_owned(),
            StoredObject {
                data: raced,
                etag,
                content_type: BLOB_CONTENT_TYPE.to_owned(),
                last_modified: Utc::now(),
            },
        );
    }
    if state.delete_key_on_next_complete.as_deref() == Some(key) {
        state.delete_key_on_next_complete = None;
        let _ = state.objects.remove(key);
    }

    if !state.uploads.contains_key(upload_id) {
        return xml_error(StatusCode::NOT_FOUND, "NoSuchUpload", "upload not found");
    }
    if let Some(resp) = check_preconditions(state, key, headers) {
        return resp;
    }

    let xml_str = String::from_utf8_lossy(body);
    let requested_parts = parse_complete_parts(&xml_str);
    if requested_parts.is_empty() {
        return xml_error(
            StatusCode::BAD_REQUEST,
            "MalformedXML",
            "missing completed parts",
        );
    }

    let Some(upload) = state.uploads.remove(upload_id) else {
        return xml_error(StatusCode::NOT_FOUND, "NoSuchUpload", "upload not found");
    };
    if upload.key != key {
        return xml_error(StatusCode::BAD_REQUEST, "InvalidArgument", "key mismatch");
    }

    let mut assembled = Vec::new();
    let mut combined_hasher = Sha256::new();
    for (part_num, req_etag) in &requested_parts {
        let Some((bytes, stored_etag)) = upload.parts.get(part_num) else {
            return xml_error(
                StatusCode::BAD_REQUEST,
                "InvalidPart",
                "referenced part missing",
            );
        };
        if stored_etag.trim_matches('"') != req_etag.trim_matches('"') {
            return xml_error(StatusCode::BAD_REQUEST, "InvalidPart", "part ETag mismatch");
        }
        assembled.extend_from_slice(bytes);
        combined_hasher.update(stored_etag.as_bytes());
    }

    let digest = hex::encode(combined_hasher.finalize());
    let final_etag = format!("\"{}-{}\"", &digest[..32], requested_parts.len());
    let now = Utc::now();

    state.objects.insert(
        key.to_owned(),
        StoredObject {
            data: assembled,
            etag: final_etag.clone(),
            content_type: upload.content_type,
            last_modified: now,
        },
    );
    state.completed_multipart_uploads += 1;

    let resp_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><CompleteMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Bucket>{}</Bucket><Key>{key}</Key><ETag>{}</ETag></CompleteMultipartUploadResult>"#,
        state.bucket,
        final_etag.replace('"', "&quot;")
    );
    finalize_response(
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/xml")
            .header(ETAG, final_etag),
        Body::from(resp_xml),
    )
}

fn handle_abort_multipart(state: &mut MockS3State, key: &str, upload_id: &str) -> Response {
    if let Some(upload) = state.uploads.remove(upload_id)
        && upload.key == key
    {
        state.aborted_uploads += 1;
    }
    finalize_response(
        Response::builder().status(StatusCode::NO_CONTENT),
        Body::empty(),
    )
}

fn handle_delete_object(state: &mut MockS3State, key: &str, headers: &HeaderMap) -> Response {
    if state.mutate_key_on_next_delete.as_deref() == Some(key) {
        state.mutate_key_on_next_delete = None;
        let raced_bytes = b"concurrent-writer-payload".to_vec();
        let etag = compute_single_etag(&raced_bytes);
        state.objects.insert(
            key.to_owned(),
            StoredObject {
                data: raced_bytes,
                etag,
                content_type: BLOB_CONTENT_TYPE.to_owned(),
                last_modified: Utc::now(),
            },
        );
    }

    if let Some(if_match) = headers.get(IF_MATCH).and_then(|v| v.to_str().ok()) {
        match state.objects.get(key) {
            None => return xml_error(StatusCode::NOT_FOUND, "NoSuchKey", "key missing"),
            Some(existing)
                if existing.etag.trim_matches('"') != if_match.trim().trim_matches('"') =>
            {
                return xml_error(
                    state.conflict_status,
                    "PreconditionFailed",
                    "ETag mismatch on DELETE",
                );
            }
            Some(_) => {}
        }
    }

    // Standard S3 DELETE returns 204 even if absent (when unconditional).
    let _ = state.objects.remove(key);
    finalize_response(
        Response::builder().status(StatusCode::NO_CONTENT),
        Body::empty(),
    )
}

fn check_preconditions(state: &MockS3State, key: &str, headers: &HeaderMap) -> Option<Response> {
    if let Some(if_none_match) = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok())
        && if_none_match.trim() == "*"
        && state.objects.contains_key(key)
    {
        return Some(xml_error(
            state.conflict_status,
            "PreconditionFailed",
            "object already exists",
        ));
    }

    if let Some(if_match) = headers.get(IF_MATCH).and_then(|v| v.to_str().ok()) {
        let expected = if_match.trim().trim_matches('"');
        match state.objects.get(key) {
            Some(existing) if existing.etag.trim_matches('"') == expected => {}
            None if state.aws_404_on_if_match_missing => {
                return Some(xml_error(
                    StatusCode::NOT_FOUND,
                    "NoSuchKey",
                    "The specified key does not exist.",
                ));
            }
            _ => {
                return Some(xml_error(
                    state.conflict_status,
                    "PreconditionFailed",
                    "ETag mismatch",
                ));
            }
        }
    }

    None
}

struct ParsedAuthHeader<'a> {
    access_key: &'a str,
    date_stamp: &'a str,
    region: &'a str,
    signed_headers: &'a str,
    signature: &'a str,
}

fn parse_sigv4_authorization(
    headers: &HeaderMap,
) -> Result<ParsedAuthHeader<'_>, (&'static str, &'static str)> {
    let auth = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(("AccessDenied", "missing Authorization header"))?;

    let rest = auth
        .strip_prefix("AWS4-HMAC-SHA256 ")
        .ok_or(("InvalidArgument", "unsupported Authorization scheme"))?;

    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;
    for part in rest.split(',') {
        let part = part.trim();
        if let Some(val) = part.strip_prefix("Credential=") {
            credential = Some(val);
        } else if let Some(val) = part.strip_prefix("SignedHeaders=") {
            signed_headers = Some(val);
        } else if let Some(val) = part.strip_prefix("Signature=") {
            signature = Some(val);
        }
    }

    let credential = credential.ok_or(("AuthorizationHeaderMalformed", "missing Credential"))?;
    let signed_headers =
        signed_headers.ok_or(("AuthorizationHeaderMalformed", "missing SignedHeaders"))?;
    let signature = signature.ok_or(("AuthorizationHeaderMalformed", "missing Signature"))?;

    let cred_parts: Vec<&str> = credential.split('/').collect();
    if cred_parts.len() != 5 || cred_parts[3] != "s3" || cred_parts[4] != "aws4_request" {
        return Err(("AuthorizationHeaderMalformed", "malformed credential scope"));
    }

    Ok(ParsedAuthHeader {
        access_key: cred_parts[0],
        date_stamp: cred_parts[1],
        region: cred_parts[2],
        signed_headers,
        signature,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_sigv4(
    method: &Method,
    path: &str,
    raw_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    expected_access_key: &str,
    secret_key: &str,
    expected_region: &str,
    expected_session_token: Option<&str>,
) -> Result<(), (&'static str, &'static str)> {
    let parsed = parse_sigv4_authorization(headers)?;
    if parsed.access_key != expected_access_key {
        return Err(("InvalidAccessKeyId", "unknown access key id"));
    }
    if parsed.region != expected_region {
        return Err(("AuthorizationHeaderMalformed", "region mismatch"));
    }

    let amz_date = headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .ok_or(("AccessDenied", "missing x-amz-date"))?;
    if !amz_date.starts_with(parsed.date_stamp) {
        return Err(("RequestTimeTooSkewed", "x-amz-date mismatch"));
    }

    let provided_hash = headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .ok_or(("XAmzContentSHA256Mismatch", "missing x-amz-content-sha256"))?;
    let actual_hash = hex::encode(Sha256::digest(body));
    if provided_hash != actual_hash {
        return Err(("XAmzContentSHA256Mismatch", "payload SHA-256 mismatch"));
    }

    if let Some(expected_token) = expected_session_token {
        let actual_token = headers
            .get("x-amz-security-token")
            .and_then(|v| v.to_str().ok())
            .ok_or(("InvalidToken", "missing x-amz-security-token"))?;
        if actual_token != expected_token {
            return Err(("InvalidToken", "session token mismatch"));
        }
    }

    let canonical_query = canonicalize_raw_query(raw_query);
    let canonical_headers = build_canonical_headers(headers, parsed.signed_headers)?;
    let canonical_request = format!(
        "{}\n{path}\n{canonical_query}\n{canonical_headers}\n{}\n{actual_hash}",
        method.as_str(),
        parsed.signed_headers
    );
    let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let scope = format!("{}/{expected_region}/s3/aws4_request", parsed.date_stamp);
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");

    let k_secret = format!("AWS4{secret_key}");
    let k_date = test_hmac_sha256(k_secret.as_bytes(), parsed.date_stamp.as_bytes());
    let k_region = test_hmac_sha256(&k_date, expected_region.as_bytes());
    let k_service = test_hmac_sha256(&k_region, b"s3");
    let k_signing = test_hmac_sha256(&k_service, b"aws4_request");
    let expected_sig = hex::encode(test_hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    if parsed.signature != expected_sig {
        return Err((
            "SignatureDoesNotMatch",
            "SigV4 signature verification failed",
        ));
    }
    Ok(())
}

fn canonicalize_raw_query(raw_query: &str) -> String {
    if raw_query.is_empty() {
        return String::new();
    }
    let mut query_pairs: Vec<(String, String)> = raw_query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (k.to_owned(), v.to_owned()),
            None => (pair.to_owned(), String::new()),
        })
        .collect();
    query_pairs.sort();
    query_pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn build_canonical_headers(
    headers: &HeaderMap,
    signed_headers_str: &str,
) -> Result<String, (&'static str, &'static str)> {
    let mut canonical_headers = String::new();
    for hname in signed_headers_str.split(';') {
        let val = if hname == "host" {
            headers
                .get(HOST)
                .and_then(|v| v.to_str().ok())
                .ok_or(("SignatureDoesNotMatch", "missing host header"))?
        } else {
            headers
                .get(hname)
                .and_then(|v| v.to_str().ok())
                .ok_or(("SignatureDoesNotMatch", "missing signed header"))?
        };
        canonical_headers.push_str(hname);
        canonical_headers.push(':');
        canonical_headers.push_str(val.trim());
        canonical_headers.push('\n');
    }
    Ok(canonical_headers)
}

fn test_hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let d = Sha256::digest(key);
        key_block[..32].copy_from_slice(&d);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

fn compute_single_etag(data: &[u8]) -> String {
    let hex_digest = hex::encode(Sha256::digest(data));
    format!("\"{}\"", &hex_digest[..32])
}

fn format_http_date(dt: DateTime<Utc>) -> String {
    dt.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

fn xml_error(status: StatusCode, code: &str, message: &str) -> Response {
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>{code}</Code><Message>{message}</Message></Error>"#
    );
    finalize_response(
        Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/xml"),
        Body::from(xml),
    )
}

fn parse_query_params(raw_query: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if raw_query.is_empty() {
        return out;
    }
    for pair in raw_query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(percent_decode(k), percent_decode(v));
        } else {
            out.insert(percent_decode(pair), String::new());
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_complete_parts(xml: &str) -> Vec<(u32, String)> {
    let mut parts = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Part>") {
        let after = &rest[start + "<Part>".len()..];
        let Some(end) = after.find("</Part>") else {
            break;
        };
        let block = &after[..end];
        let part_num = block.find("<PartNumber>").and_then(|s| {
            let b = &block[s + "<PartNumber>".len()..];
            b.find("</PartNumber>")
                .and_then(|e| b[..e].trim().parse::<u32>().ok())
        });
        let etag = block.find("<ETag>").and_then(|s| {
            let b = &block[s + "<ETag>".len()..];
            b.find("</ETag>").map(|e| b[..e].replace("&quot;", "\""))
        });
        if let (Some(n), Some(e)) = (part_num, etag) {
            parts.push((n, e));
        }
        rest = &after[end + "</Part>".len()..];
    }
    parts
}

async fn recv_matching_event(
    stream: &mut SyncEventStream,
    predicate: impl Fn(&SyncEvent) -> bool,
) -> Result<SyncEvent, String> {
    timeout(Duration::from_secs(4), async {
        loop {
            match stream.next_event().await {
                Some(Ok(evt)) if predicate(&evt) => return Ok(evt),
                Some(Ok(_) | Err(StorageError::WatchLagged { .. })) => {}
                Some(Err(err)) => return Err(format!("unexpected watch error: {err}")),
                None => return Err("sync stream closed before matching event".to_owned()),
            }
        }
    })
    .await
    .map_err(|_| "timed out waiting for S3 sync event".to_owned())?
}

fn assert_zero_knowledge_headers(requests: &[RecordedRequest]) {
    for req in requests {
        for header_name in req.headers.keys() {
            assert!(
                !header_name.starts_with("x-amz-meta-"),
                "plain custom metadata header `{header_name}` violates zero-knowledge storage invariant"
            );
            assert_ne!(
                header_name, "content-disposition",
                "Content-Disposition header must never be sent"
            );
        }
        if (req.method == "PUT" && !req.query.contains("partNumber="))
            || (req.method == "POST" && req.query.contains("uploads"))
        {
            assert_eq!(
                req.headers.get("content-type").map(String::as_str),
                Some(BLOB_CONTENT_TYPE),
                "expected application/octet-stream on {} {}?{}",
                req.method,
                req.path,
                req.query
            );
        }
    }
}

#[tokio::test]
async fn s3_crud_streaming_get_head_and_paginated_list_enforce_blind_invariants() {
    let mock = MockS3Handle::start().await.unwrap();
    mock.set_list_page_size(2); // Force 3 ListObjectsV2 pages for 5 blobs.
    let driver = mock.backend().unwrap();
    let backend: Arc<dyn StorageBackend> = Arc::new(driver.clone());

    let ws = WorkspaceId::random();
    backend.mount_workspace(&ws).await.unwrap();

    // Put 5 opaque blobs in non-sorted insertion order (including an empty 0-byte blob).
    let blobs = [
        ("blob_e", b"ciphertext-epsilon".to_vec()),
        ("blob_a", b"ciphertext-alpha-0123456789".to_vec()),
        ("blob_empty", Vec::new()),
        ("blob_d", b"ciphertext-delta".to_vec()),
        ("blob_b", b"ciphertext-beta".to_vec()),
    ];

    let mut stored_meta = BTreeMap::new();
    for (name, bytes) in &blobs {
        let addr = BlobAddress::new(ws.clone(), BlobId::new(*name).unwrap());
        let meta = backend
            .put_blob_atomic(
                &addr,
                BlobStream::from_bytes_chunked(bytes, 5),
                WriteCondition::if_not_exists(),
            )
            .await
            .unwrap();
        assert_eq!(meta.workspace_id, ws);
        assert_eq!(meta.id.as_str(), *name);
        assert_eq!(meta.size_bytes, u64::try_from(bytes.len()).unwrap());
        assert_eq!(meta.content_type(), BLOB_CONTENT_TYPE);
        stored_meta.insert(*name, meta);
    }

    // Verify `head_blob` matches stored metadata without downloading ciphertext.
    let addr_a = BlobAddress::new(ws.clone(), BlobId::new("blob_a").unwrap());
    let head_meta = driver.head_blob(&addr_a).await.unwrap();
    assert_eq!(head_meta.version, stored_meta["blob_a"].version);
    assert_eq!(head_meta.size_bytes, stored_meta["blob_a"].size_bytes);
    assert_eq!(head_meta.content_type(), BLOB_CONTENT_TYPE);

    // Missing blob returns StorageError::NotFound on both head_blob and get_blob.
    let missing_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_missing").unwrap());
    assert!(
        driver
            .head_blob(&missing_addr)
            .await
            .unwrap_err()
            .is_not_found()
    );
    assert!(
        backend
            .get_blob(&missing_addr)
            .await
            .unwrap_err()
            .is_not_found()
    );

    // Streaming GET verifies exact bytes and metadata.
    let obj = backend.get_blob(&addr_a).await.unwrap();
    assert_eq!(obj.content_type(), BLOB_CONTENT_TYPE);
    let (bytes_a, fetched_meta) = obj.into_bytes().await.unwrap();
    assert_eq!(bytes_a, b"ciphertext-alpha-0123456789");
    assert_eq!(fetched_meta.version, stored_meta["blob_a"].version);

    // Empty 0-byte blob round-trips cleanly.
    let addr_empty = BlobAddress::new(ws.clone(), BlobId::new("blob_empty").unwrap());
    let (empty_bytes, empty_meta) = backend
        .get_blob(&addr_empty)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(empty_bytes, [] as [u8; 0]);
    assert_eq!(empty_meta.size_bytes, 0);

    // Paginated `list_blobs` aggregates all 3 pages in deterministic ascending BlobId order.
    let listed = backend.list_blobs(&ws).await.unwrap();
    let listed_ids: Vec<&str> = listed.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(
        listed_ids,
        vec!["blob_a", "blob_b", "blob_d", "blob_e", "blob_empty"]
    );

    // Every single HTTP call must pass SigV4 verification and zero-knowledge header checks.
    let reqs = mock.recorded_requests();
    assert!(mock.sigv4_verified() >= reqs.len());
    assert_zero_knowledge_headers(&reqs);
    assert!(
        reqs.iter().any(|r| r.query.contains("continuation-token=")),
        "expected multi-page ListObjectsV2 continuation token"
    );
}

async fn assert_unmounted_workspace_rejected(
    driver: &S3StorageBackend,
    ws: &WorkspaceId,
    addr: &BlobAddress,
) {
    assert!(
        driver
            .list_blobs(ws)
            .await
            .is_err_and(|e| e.is_workspace_not_mounted())
    );
    assert!(
        driver
            .get_blob(addr)
            .await
            .is_err_and(|e| e.is_workspace_not_mounted())
    );
    assert!(
        driver
            .head_blob(addr)
            .await
            .is_err_and(|e| e.is_workspace_not_mounted())
    );
    assert!(
        driver
            .put_blob_atomic(
                addr,
                BlobStream::from_bytes(b"nope".to_vec()),
                WriteCondition::any(),
            )
            .await
            .is_err_and(|e| e.is_workspace_not_mounted())
    );
    assert!(
        driver
            .delete_blob(addr, None)
            .await
            .is_err_and(|e| e.is_workspace_not_mounted())
    );
    assert!(
        driver
            .watch_sync_state(ws)
            .await
            .is_err_and(|e| e.is_workspace_not_mounted())
    );
}

#[tokio::test]
async fn s3_strict_workspace_mount_isolation_and_unmount_lifecycle() {
    let mock = MockS3Handle::start().await.unwrap();
    let driver = mock.backend().unwrap();

    let ws_mounted = WorkspaceId::random();
    let ws_unmounted = WorkspaceId::random();

    // Seed an object directly in an unmounted workspace on the remote S3 store.
    let unmounted_blob = BlobId::new("blob_secret_org").unwrap();
    let unmounted_addr = BlobAddress::new(ws_unmounted.clone(), unmounted_blob);
    mock.put_remote_raw(
        &unmounted_addr.s3_key(None),
        b"other-org-ciphertext".to_vec(),
    );

    // All operations on an unmounted workspace fail locally with WorkspaceNotMounted
    // WITHOUT sending a single network request for that workspace.
    assert_unmounted_workspace_rejected(&driver, &ws_unmounted, &unmounted_addr).await;
    assert!(
        mock.recorded_requests().is_empty(),
        "unmounted workspace operations must never touch the remote S3 store"
    );

    // Mount ws_mounted and write a blob; unmounted workspace remains invisible and unqueried.
    driver.mount_workspace(&ws_mounted).await.unwrap();
    driver.mount_workspace(&ws_mounted).await.unwrap();
    assert!(driver.is_workspace_mounted(&ws_mounted).await.unwrap());
    assert!(!driver.is_workspace_mounted(&ws_unmounted).await.unwrap());
    assert_eq!(
        driver.mounted_workspaces().await.unwrap(),
        vec![ws_mounted.clone()]
    );

    let mounted_addr = BlobAddress::new(ws_mounted.clone(), BlobId::new("blob_1").unwrap());
    driver
        .put_blob_atomic(
            &mounted_addr,
            BlobStream::from_bytes(b"mounted-data".to_vec()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap();

    let mut watcher = driver.watch_sync_state(&ws_mounted).await.unwrap();

    // Unmounting closes active watchers cleanly without deleting remote objects.
    driver.unmount_workspace(&ws_mounted).await.unwrap();
    driver.unmount_workspace(&ws_mounted).await.unwrap();
    assert!(!driver.is_workspace_mounted(&ws_mounted).await.unwrap());
    let closed = timeout(Duration::from_secs(2), watcher.next_event())
        .await
        .unwrap();
    assert!(closed.is_none(), "watcher must close cleanly on unmount");

    assert!(
        driver
            .get_blob(&mounted_addr)
            .await
            .unwrap_err()
            .is_workspace_not_mounted()
    );

    // Remounting preserves remote objects intact.
    driver.mount_workspace(&ws_mounted).await.unwrap();
    let (data, _) = driver
        .get_blob(&mounted_addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(data, b"mounted-data");

    for req in mock.recorded_requests() {
        assert!(
            !req.path.contains(ws_unmounted.as_str()) && !req.query.contains(ws_unmounted.as_str()),
            "unmounted workspace leaked into S3 request: {req:?}"
        );
    }
}

#[tokio::test]
async fn s3_optimistic_concurrency_put_preconditions_and_conflict_mapping() {
    let mock = MockS3Handle::start().await.unwrap();
    let driver = mock.backend().unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();

    let mut watcher = driver.watch_sync_state(&ws).await.unwrap();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_cas").unwrap());
    let bogus_v1 = VersionToken::new("stale-etag-0000").unwrap();

    // IfMatch on missing blob -> 412 -> Conflict with actual=None.
    let err = driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"first".to_vec()),
            WriteCondition::if_match(bogus_v1.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err,
        StorageError::Conflict {
            workspace_id: ws.as_str().to_owned(),
            blob_id: "blob_cas".to_owned(),
            expected: Some("stale-etag-0000".to_owned()),
            actual: None,
        }
    );

    // IfNotExists creates v1.
    let v1 = driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"v1-ciphertext".to_vec()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap();

    // Duplicate IfNotExists -> 412 -> Conflict with actual=Some(v1).
    let dup_err = driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"duplicate".to_vec()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        dup_err,
        StorageError::Conflict {
            workspace_id: ws.as_str().to_owned(),
            blob_id: "blob_cas".to_owned(),
            expected: None,
            actual: Some(v1.version.as_str().to_owned()),
        }
    );

    let conflict_evt = recv_matching_event(&mut watcher, |e| {
        e.state.is_conflict()
            && e.blob_id
                .as_ref()
                .is_some_and(|id| id.as_str() == "blob_cas")
    })
    .await
    .unwrap();
    assert!(conflict_evt.conflict.is_some());

    // 409 Conflict status code also maps cleanly to StorageError::Conflict.
    mock.set_conflict_status(StatusCode::CONFLICT);
    let conflict_409 = driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"v2-stale".to_vec()),
            WriteCondition::if_match(bogus_v1),
        )
        .await
        .unwrap_err();
    assert!(conflict_409.is_conflict());
    mock.set_conflict_status(StatusCode::PRECONDITION_FAILED);

    // IfMatch with current v1 succeeds and advances ETag to v2.
    let v2 = driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"v2-ciphertext-updated".to_vec()),
            WriteCondition::if_match(v1.version.clone()),
        )
        .await
        .unwrap();
    assert_ne!(v2.version, v1.version);
}

#[tokio::test]
async fn s3_conditional_delete_handles_not_found_stale_etag_and_races() {
    let mock = MockS3Handle::start().await.unwrap();
    let driver = mock.backend().unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();

    let missing_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_never_existed").unwrap());
    assert!(
        driver
            .delete_blob(&missing_addr, None)
            .await
            .unwrap_err()
            .is_not_found()
    );

    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_del_cas").unwrap());
    let v1 = driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"v1-bytes".to_vec()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap();
    let v2 = driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"v2-bytes".to_vec()),
            WriteCondition::if_match(v1.version.clone()),
        )
        .await
        .unwrap();

    // Conditional delete with stale v1 fails with Conflict and preserves v2.
    let stale_del = driver
        .delete_blob(&addr, Some(&v1.version))
        .await
        .unwrap_err();
    assert_eq!(
        stale_del,
        StorageError::Conflict {
            workspace_id: ws.as_str().to_owned(),
            blob_id: "blob_del_cas".to_owned(),
            expected: Some(v1.version.as_str().to_owned()),
            actual: Some(v2.version.as_str().to_owned()),
        }
    );

    // Simulate a concurrent writer changing the object between HEAD and DELETE so the
    // `If-Match` header on DELETE itself catches the race atomically with 412 -> Conflict.
    mock.arm_mutate_on_next_delete(&addr.s3_key(None));
    let raced_del = driver
        .delete_blob(&addr, Some(&v2.version))
        .await
        .unwrap_err();
    assert!(raced_del.is_conflict());

    // Fetch latest version after the simulated race and delete conditionally with matching ETag.
    let latest = driver.head_blob(&addr).await.unwrap();
    driver
        .delete_blob(&addr, Some(&latest.version))
        .await
        .unwrap();
    assert!(driver.head_blob(&addr).await.unwrap_err().is_not_found());
}

#[tokio::test]
async fn s3_streaming_multipart_upload_and_download_with_etag_concurrency() {
    let mock = MockS3Handle::start().await.unwrap();
    let driver = mock.backend().unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();

    // Build an 11 MiB deterministic encrypted-like payload (2 x 5 MiB parts + 1 x 1 MiB part).
    let total_len = 2 * MIN_S3_MULTIPART_PART_SIZE + 1024 * 1024;
    let payload: Vec<u8> = (0..total_len)
        .map(|i| u8::try_from((i.wrapping_mul(31).wrapping_add(17)) & 0xFF).unwrap())
        .collect();

    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_large_mp").unwrap());
    let stream = BlobStream::from_bytes_chunked(&payload, 256 * 1024);

    let meta = driver
        .put_blob_atomic(&addr, stream, WriteCondition::if_not_exists())
        .await
        .unwrap();
    assert_eq!(meta.size_bytes, u64::try_from(total_len).unwrap());
    assert_eq!(meta.content_type(), BLOB_CONTENT_TYPE);
    assert_eq!(mock.completed_multipart_uploads(), 1);
    assert_eq!(mock.active_uploads(), 0);
    assert_eq!(mock.aborted_uploads(), 0);

    // Verify 3 UploadPart requests were issued with partNumber=1,2,3.
    let reqs = mock.recorded_requests();
    assert_zero_knowledge_headers(&reqs);
    let upload_parts: Vec<&RecordedRequest> = reqs
        .iter()
        .filter(|r| r.method == "PUT" && r.query.contains("partNumber="))
        .collect();
    assert_eq!(upload_parts.len(), 3);

    // HeadObject reports the exact 11 MiB length and matching multipart ETag.
    let head = driver.head_blob(&addr).await.unwrap();
    assert_eq!(head.size_bytes, u64::try_from(total_len).unwrap());
    assert_eq!(head.version, meta.version);

    // Streaming GET reassembles all 11 MiB across multiple network chunks without corruption.
    let obj = driver.get_blob(&addr).await.unwrap();
    let (mut get_stream, get_meta) = obj.into_parts();
    assert_eq!(get_meta.version, meta.version);
    let mut reassembled = Vec::with_capacity(total_len);
    let mut chunk_count = 0usize;
    while let Some(chunk) = get_stream.next_chunk().await {
        let bytes = chunk.unwrap();
        chunk_count += 1;
        reassembled.extend_from_slice(&bytes);
    }
    assert!(chunk_count > 1, "expected multi-chunk streaming GET");
    assert_eq!(reassembled, payload);

    // Multipart IfNotExists on existing blob fast-fails with Conflict without leaving orphan uploads.
    let dup_stream =
        BlobStream::from_bytes_chunked(&payload[..MIN_S3_MULTIPART_PART_SIZE + 64], 512 * 1024);
    let dup_err = driver
        .put_blob_atomic(&addr, dup_stream, WriteCondition::if_not_exists())
        .await
        .unwrap_err();
    assert!(dup_err.is_conflict());
    assert_eq!(mock.active_uploads(), 0);
}

#[tokio::test]
async fn s3_multipart_upload_aborts_cleanly_on_stream_server_and_complete_race_errors() {
    let mock = MockS3Handle::start().await.unwrap();
    let driver = mock.backend().unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();

    // Case 1: Mid-stream error AFTER part 1 (>= 5 MiB) has already been uploaded.
    let addr_stream_err = BlobAddress::new(ws.clone(), BlobId::new("blob_stream_fail").unwrap());
    let failing_stream = BlobStream::from_fallible_chunks([
        Ok(vec![0xAA; MIN_S3_MULTIPART_PART_SIZE]),
        Ok(vec![0xBB; 64 * 1024]),
        Err(StorageError::StreamError(
            "simulated encryption stream read failure".to_owned(),
        )),
    ]);

    let err = driver
        .put_blob_atomic(&addr_stream_err, failing_stream, WriteCondition::any())
        .await
        .unwrap_err();
    assert!(matches!(err, StorageError::StreamError(_)));
    assert_eq!(mock.active_uploads(), 0, "orphan multipart upload leaked!");
    assert_eq!(mock.aborted_uploads(), 1);
    assert!(
        driver
            .head_blob(&addr_stream_err)
            .await
            .unwrap_err()
            .is_not_found()
    );

    // Case 2: Server returns 500 InternalError on UploadPart #2 -> must abort cleanly.
    mock.set_fail_upload_part_number(Some(2));
    let addr_server_err = BlobAddress::new(ws.clone(), BlobId::new("blob_part2_fail").unwrap());
    let two_part_stream = BlobStream::from_chunks([
        vec![0x11; MIN_S3_MULTIPART_PART_SIZE],
        vec![0x22; 128 * 1024],
    ]);

    let err2 = driver
        .put_blob_atomic(&addr_server_err, two_part_stream, WriteCondition::any())
        .await
        .unwrap_err();
    assert!(matches!(err2, StorageError::BackendUnavailable(_)));
    assert_eq!(mock.active_uploads(), 0);
    assert_eq!(mock.aborted_uploads(), 2);
    assert!(
        driver
            .head_blob(&addr_server_err)
            .await
            .unwrap_err()
            .is_not_found()
    );
    mock.set_fail_upload_part_number(None);

    // Case 3: Concurrent writer creates the object while multipart parts are uploading,
    // causing CompleteMultipartUpload (`If-None-Match: *`) to return 412 -> must abort cleanly!
    let addr_race = BlobAddress::new(ws.clone(), BlobId::new("blob_complete_race").unwrap());
    mock.arm_insert_on_next_complete(&addr_race.s3_key(None));
    let race_stream = BlobStream::from_chunks([
        vec![0x33; MIN_S3_MULTIPART_PART_SIZE],
        vec![0x44; 64 * 1024],
    ]);

    let err3 = driver
        .put_blob_atomic(&addr_race, race_stream, WriteCondition::if_not_exists())
        .await
        .unwrap_err();
    assert!(err3.is_conflict());
    assert_eq!(mock.active_uploads(), 0);
    assert_eq!(mock.aborted_uploads(), 3);
}

#[tokio::test]
async fn s3_watch_sync_state_observes_remote_changes_and_outage_recovery() {
    let mock = MockS3Handle::start().await.unwrap();
    let driver = mock.backend().unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();

    let mut watcher = driver.watch_sync_state(&ws).await.unwrap();

    // 1. Local put emits Syncing -> Synced.
    let local_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_local").unwrap());
    let local_meta = driver
        .put_blob_atomic(
            &local_addr,
            BlobStream::from_bytes(b"local-v1".to_vec()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap();

    let syncing_evt = recv_matching_event(&mut watcher, |e| {
        e.state.is_syncing() && e.blob_id.as_ref() == Some(&local_addr.blob_id)
    })
    .await
    .unwrap();
    assert_eq!(syncing_evt.workspace_id, ws);

    let synced_evt = recv_matching_event(&mut watcher, |e| {
        e.state.is_synced()
            && e.blob_id.as_ref() == Some(&local_addr.blob_id)
            && e.version.as_ref() == Some(&local_meta.version)
    })
    .await
    .unwrap();
    assert_eq!(synced_evt.version.as_ref(), Some(&local_meta.version));

    // 2. External remote client creates an object -> background poller emits Synced with new ETag.
    let remote_id = BlobId::new("blob_remote_peer").unwrap();
    let remote_addr = BlobAddress::new(ws.clone(), remote_id.clone());
    let remote_etag_v1 = mock.put_remote_raw(&remote_addr.s3_key(None), b"peer-v1".to_vec());

    let peer_add_evt = recv_matching_event(&mut watcher, |e| {
        e.state.is_synced()
            && e.blob_id.as_ref() == Some(&remote_id)
            && e.version.as_ref().map(VersionToken::as_str) == Some(remote_etag_v1.as_str())
    })
    .await
    .unwrap();
    assert_eq!(peer_add_evt.workspace_id, ws);

    // 3. External remote client deletes the object -> background poller emits Synced with version=None.
    mock.delete_remote_raw(&remote_addr.s3_key(None));
    let peer_del_evt = recv_matching_event(&mut watcher, |e| {
        e.state.is_synced() && e.blob_id.as_ref() == Some(&remote_id) && e.version.is_none()
    })
    .await
    .unwrap();
    assert_eq!(peer_del_evt.blob_id.as_ref(), Some(&remote_id));

    // 4. Outage (503) transitions workspace to Error, and clearing outage recovers to Synced.
    mock.set_force_status(Some(StatusCode::SERVICE_UNAVAILABLE));
    let err_evt = recv_matching_event(&mut watcher, |e| e.blob_id.is_none() && e.state.is_error())
        .await
        .unwrap();
    assert!(err_evt.state.is_error());

    mock.set_force_status(None);
    let recovered_evt =
        recv_matching_event(&mut watcher, |e| e.blob_id.is_none() && e.state.is_synced())
            .await
            .unwrap();
    assert!(recovered_evt.state.is_synced());

    // 5. Shutting down the mock server causes genuine connection-refused Offline transition.
    mock.shutdown();
    let offline_evt = recv_matching_event(&mut watcher, |e| {
        e.blob_id.is_none() && e.state.is_offline()
    })
    .await
    .unwrap();
    assert!(offline_evt.state.is_offline());
}

#[tokio::test]
async fn s3_sigv4_rejects_bad_credentials_and_supports_session_token_and_prefix() {
    let session_token = "FwoGZXIvYXdzEBYaD_test_sts_token";
    let mock = MockS3Handle::start_with_session_token(Some(session_token.to_owned()))
        .await
        .unwrap();

    // 1. Wrong secret key is rejected by SigV4 verification (403 SignatureDoesNotMatch).
    let bad_creds =
        S3Credentials::new(TEST_ACCESS_KEY, "wrong-secret-key").with_session_token(session_token);
    let bad_cfg = S3StorageConfig::new(&mock.endpoint, TEST_BUCKET, TEST_REGION, bad_creds)
        .with_force_path_style(true)
        .with_allow_insecure_http(true);
    let bad_driver = S3StorageBackend::new(bad_cfg).unwrap();
    let ws = WorkspaceId::random();
    let err = bad_driver.mount_workspace(&ws).await.unwrap_err();
    assert!(
        err.to_string().contains("SignatureDoesNotMatch") || err.to_string().contains("403"),
        "expected SigV4 rejection, got: {err}"
    );

    // 2. Valid credentials + STS session token + sanitized key prefix succeed end-to-end.
    mock.clear_recorded_requests();
    let good_creds =
        S3Credentials::new(TEST_ACCESS_KEY, TEST_SECRET_KEY).with_session_token(session_token);
    let prefixed_cfg = S3StorageConfig::new(&mock.endpoint, TEST_BUCKET, TEST_REGION, good_creds)
        .with_force_path_style(true)
        .with_allow_insecure_http(true)
        .with_key_prefix("/org-vault/tenant_1/");
    let driver = S3StorageBackend::new(prefixed_cfg).unwrap();

    driver.mount_workspace(&ws).await.unwrap();
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_prefixed").unwrap());
    assert_eq!(
        driver.object_key(&addr),
        format!("org-vault/tenant_1/{}/blob_prefixed", ws.as_str())
    );

    driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"prefixed-ciphertext".to_vec()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap();

    let listed = driver.list_blobs(&ws).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id.as_str(), "blob_prefixed");

    let (fetched, _) = driver
        .get_blob(&addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(fetched, b"prefixed-ciphertext");

    let reqs = mock.recorded_requests();
    assert_zero_knowledge_headers(&reqs);
    assert!(
        reqs.iter().any(|r| r.path.ends_with(&format!(
            "/org-vault/tenant_1/{}/blob_prefixed",
            ws.as_str()
        ))),
        "expected prefixed object key path in recorded S3 requests"
    );
    assert!(
        reqs.iter().all(
            |r| r.headers.get("x-amz-security-token").map(String::as_str) == Some(session_token)
        ),
        "expected x-amz-security-token on every STS-authenticated request"
    );
}

#[tokio::test]
async fn s3_if_match_aws_404_nosuchkey_maps_to_conflict_for_single_and_multipart_put() {
    let mock = MockS3Handle::start().await.unwrap();
    mock.set_aws_404_on_if_match_missing(true);
    let driver = mock.backend().unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();

    let mut watcher = driver.watch_sync_state(&ws).await.unwrap();
    let missing_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_aws_404_single").unwrap());
    let expected_ver = VersionToken::new("expected-v1").unwrap();

    // 1. Single-part PUT with IfMatch on a missing object returns AWS 404 NoSuchKey -> Conflict + SyncState::Conflict.
    let err = driver
        .put_blob_atomic(
            &missing_addr,
            BlobStream::from_bytes(b"payload".to_vec()),
            WriteCondition::if_match(expected_ver.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err,
        StorageError::Conflict {
            workspace_id: ws.as_str().to_owned(),
            blob_id: "blob_aws_404_single".to_owned(),
            expected: Some("expected-v1".to_owned()),
            actual: None,
        }
    );
    let conflict_evt = recv_matching_event(&mut watcher, |e| {
        e.state.is_conflict() && e.blob_id.as_ref() == Some(&missing_addr.blob_id)
    })
    .await
    .unwrap();
    assert!(conflict_evt.conflict.is_some());

    // 2. Multipart PUT with IfMatch where the object is deleted mid-upload before CompleteMultipartUpload
    // returns AWS 404 NoSuchKey -> Conflict + SyncState::Conflict + AbortMultipartUpload (zero orphans).
    let mp_addr = BlobAddress::new(ws.clone(), BlobId::new("blob_aws_404_mp").unwrap());
    let initial = driver
        .put_blob_atomic(
            &mp_addr,
            BlobStream::from_bytes(b"seed-v1".to_vec()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap();

    mock.arm_delete_on_next_complete(&mp_addr.s3_key(None));
    let mp_stream = BlobStream::from_chunks([
        vec![0x55; MIN_S3_MULTIPART_PART_SIZE],
        vec![0x66; 64 * 1024],
    ]);
    let mp_err = driver
        .put_blob_atomic(
            &mp_addr,
            mp_stream,
            WriteCondition::if_match(initial.version.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(
        mp_err,
        StorageError::Conflict {
            workspace_id: ws.as_str().to_owned(),
            blob_id: "blob_aws_404_mp".to_owned(),
            expected: Some(initial.version.as_str().to_owned()),
            actual: None,
        }
    );
    assert_eq!(mock.active_uploads(), 0);
    assert_eq!(mock.aborted_uploads(), 1);
    let mp_conflict_evt = recv_matching_event(&mut watcher, |e| {
        e.state.is_conflict() && e.blob_id.as_ref() == Some(&mp_addr.blob_id)
    })
    .await
    .unwrap();
    assert!(mp_conflict_evt.conflict.is_some());
}

#[tokio::test]
async fn s3_streaming_get_exceeds_request_timeout_while_stalled_control_call_times_out() {
    let mock = MockS3Handle::start().await.unwrap();
    let cfg = mock
        .config()
        .with_request_timeout(Duration::from_millis(200));
    let driver = S3StorageBackend::new(cfg).unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();

    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_slow_stream").unwrap());
    let payload: Vec<u8> = (0_u8..250).collect();
    driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(payload.clone()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap();

    // Stream 5 chunks of 50 bytes spaced 70 ms apart (~350 ms total > 200 ms request_timeout,
    // while each inter-chunk read stays well under the 200 ms per-read stall timeout).
    mock.set_stream_get_slow_chunks(Some((50, Duration::from_millis(70))));
    let (downloaded, _) = driver
        .get_blob(&addr)
        .await
        .unwrap()
        .into_bytes()
        .await
        .unwrap();
    assert_eq!(downloaded, payload);
    mock.set_stream_get_slow_chunks(None);

    // Bounded control call (`HeadObject`) delayed past `request_timeout` MUST time out cleanly.
    mock.arm_delay_next_head(Duration::from_millis(350));
    let head_err = driver.head_blob(&addr).await.unwrap_err();
    assert!(
        matches!(head_err, StorageError::Offline(_)),
        "expected timed-out HEAD to map to Offline, got: {head_err}"
    );
}

#[tokio::test]
async fn s3_stale_reconcile_listing_during_local_put_emits_no_phantom_deletion() {
    let mock = MockS3Handle::start().await.unwrap();
    let driver = mock.backend().unwrap();
    let ws = WorkspaceId::random();
    driver.mount_workspace(&ws).await.unwrap();

    let mut watcher = driver.watch_sync_state(&ws).await.unwrap();

    // Pause the next `ListObjectsV2` response AFTER it snapshots the empty remote workspace.
    let (entered_rx, release_tx) = mock.arm_next_list_barrier();
    let driver_reconcile = driver.clone();
    let ws_reconcile = ws.clone();
    let reconcile_task = tokio::spawn(async move {
        driver_reconcile
            .reconcile_workspace(&ws_reconcile)
            .await
            .unwrap()
    });

    timeout(Duration::from_secs(2), entered_rx)
        .await
        .unwrap()
        .unwrap();

    // Perform a local put while the stale empty listing is paused in flight.
    let addr = BlobAddress::new(ws.clone(), BlobId::new("blob_concurrent_put").unwrap());
    let put_meta = driver
        .put_blob_atomic(
            &addr,
            BlobStream::from_bytes(b"fresh-local-ciphertext".to_vec()),
            WriteCondition::if_not_exists(),
        )
        .await
        .unwrap();

    // Drain the expected local Syncing -> Synced events.
    let _ = recv_matching_event(&mut watcher, |e| {
        e.state.is_synced()
            && e.blob_id.as_ref() == Some(&addr.blob_id)
            && e.version.as_ref() == Some(&put_meta.version)
    })
    .await
    .unwrap();

    // Release the stale pre-put empty listing; mutation_epoch guard must discard it completely.
    let _ = release_tx.send(());
    let stale_events = reconcile_task.await.unwrap();
    assert!(
        stale_events.is_empty(),
        "stale listing must not emit phantom deletion events: {stale_events:?}"
    );

    // Subsequent fresh reconcile observes the blob intact with zero phantom deletions.
    let fresh_events = driver.reconcile_workspace(&ws).await.unwrap();
    assert!(
        fresh_events.is_empty(),
        "fresh reconcile should match local snapshot with zero spurious diff: {fresh_events:?}"
    );
}

#[tokio::test]
async fn s3_no_such_bucket_404_returns_backend_unavailable_and_unsubscribed_mounts_do_not_poll() {
    let mock = MockS3Handle::start().await.unwrap();
    let ws = WorkspaceId::random();

    // 1. Missing bucket returns HTTP 404 NoSuchBucket -> BackendUnavailable (NOT StorageError::NotFound).
    let wrong_bucket_cfg = S3StorageConfig::new(
        &mock.endpoint,
        "nonexistent-bucket",
        TEST_REGION,
        S3Credentials::new(TEST_ACCESS_KEY, TEST_SECRET_KEY),
    )
    .with_force_path_style(true)
    .with_allow_insecure_http(true);
    let wrong_driver = S3StorageBackend::new(wrong_bucket_cfg).unwrap();
    let mount_err = wrong_driver.mount_workspace(&ws).await.unwrap_err();
    assert!(!mount_err.is_not_found());
    assert!(
        matches!(mount_err, StorageError::BackendUnavailable(ref msg) if msg.contains("NoSuchBucket")),
        "expected NoSuchBucket BackendUnavailable, got: {mount_err}"
    );

    // 2. Mounting a workspace with zero `watch_sync_state` subscribers does NOT fire redundant
    // background `ListObjectsV2` polls.
    mock.clear_recorded_requests();
    let driver =
        S3StorageBackend::new(mock.config().with_watch_interval(Duration::from_millis(15)))
            .unwrap();
    driver.mount_workspace(&ws).await.unwrap();
    tokio::time::sleep(Duration::from_millis(90)).await;

    let list_calls = mock
        .recorded_requests()
        .iter()
        .filter(|r| r.method == "GET" && r.query.contains("list-type=2"))
        .count();
    assert_eq!(
        list_calls, 1,
        "expected exactly 1 initial ListObjectsV2 on mount and zero unsubscribed background polls"
    );
}
