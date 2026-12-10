//! Shared incremental bounded HTTP response readers and URL-sanitized error helpers
//! for blind storage backends (`gdrive`, `onedrive`, `s3`).
//!
//! Enforces strict observed-byte ceilings independent of untrusted `Content-Length`
//! headers so oversized or chunked provider responses cannot cause unbounded memory
//! allocation.

use reqwest::Response;
use serde::de::DeserializeOwned;

use crate::error::StorageError;

/// Maximum byte length for paginated JSON/XML listing responses (e.g. Drive `files.list`/
/// `changes.list`, Graph `/children`/`/delta`, S3 `ListObjectsV2`).
pub(crate) const MAX_STORAGE_LIST_PAGE_BYTES: usize = 2 * 1024 * 1024; // 2 MiB

/// Maximum byte length for single-object control/metadata JSON or XML responses
/// (e.g. `files.get`, `createUploadSession`, `CreateMultipartUpload`, `CompleteMultipartUpload`).
pub(crate) const MAX_STORAGE_CONTROL_BODY_BYTES: usize = 256 * 1024; // 256 KiB

/// Maximum byte length inspected for provider HTTP error bodies before falling back to
/// status-only sanitized diagnostics.
pub(crate) const MAX_STORAGE_ERROR_BODY_BYTES: usize = 64 * 1024; // 64 KiB

/// Maximum number of paginated HTTP pages fetched during a single listing/delta/folder lookup.
pub(crate) const MAX_STORAGE_LIST_PAGES: usize = 256;

/// Maximum cumulative items inspected/collected during a single listing/delta call.
pub(crate) const MAX_STORAGE_LIST_ITEMS: usize = 50_000;

/// Maximum cumulative response bytes read across all pages of a single listing/delta call.
pub(crate) const MAX_STORAGE_LIST_TOTAL_BYTES: usize = 32 * 1024 * 1024; // 32 MiB

/// Result of reading a provider HTTP error response body within a strict byte cap.
#[derive(Debug)]
pub(crate) enum BoundedErrorBody {
    /// Full error body was read within `max_bytes`.
    Complete(Vec<u8>),
    /// Error body exceeded `max_bytes` or failed to stream cleanly; callers must fall back
    /// to fixed HTTP-status diagnostics without parsing partial bodies.
    OversizedOrUnavailable,
}

/// Formats a `reqwest::Error` while stripping any `userinfo@`, `?query`, and `#fragment`
/// from its URL so pre-authenticated tokens, upload IDs, or pagination cursors never leak
/// into errors, tracing logs, or sync state DTOs.
pub(crate) fn sanitize_reqwest_error_url(err: &reqwest::Error) -> String {
    let kind = if err.is_timeout() {
        "request timed out"
    } else if err.is_connect() {
        "connection failed"
    } else if err.is_redirect() {
        "redirect policy rejected response"
    } else if err.is_decode() {
        "response decoding failed"
    } else if err.is_body() {
        "response body stream failed"
    } else if err.is_request() {
        "request failed"
    } else {
        "HTTP transport failed"
    };

    if let Some(url) = err.url() {
        let mut sanitized = url.clone();
        let _ = sanitized.set_username("");
        let _ = sanitized.set_password(None);
        sanitized.set_query(None);
        sanitized.set_fragment(None);
        format!("{kind} ({sanitized})")
    } else {
        kind.to_owned()
    }
}

/// Incrementally reads a `reqwest::Response` body up to `max_bytes` observed bytes.
///
/// Fast-fails if `Content-Length` exceeds `max_bytes`, never preallocates untrusted
/// `Content-Length` sizes beyond 64 KiB, and aborts immediately on the first chunk that
/// would push observed bytes past `max_bytes`.
pub(crate) async fn read_response_bytes_bounded(
    mut resp: Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, StorageError> {
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if let Some(content_len) = resp.content_length()
        && content_len > max_u64
    {
        return Err(StorageError::BackendUnavailable(format!(
            "{label} exceeded maximum allowed size of {max_bytes} byte(s)"
        )));
    }

    let initial_cap = resp
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map_or(0, |len| len.min(max_bytes).min(64 * 1024));
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        StorageError::StreamError(format!(
            "failed reading {label}: {}",
            sanitize_reqwest_error_url(&err)
        ))
    })? {
        let remaining = max_bytes.saturating_sub(buf.len());
        if chunk.len() > remaining {
            return Err(StorageError::BackendUnavailable(format!(
                "{label} exceeded maximum allowed size of {max_bytes} byte(s)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(buf)
}

/// Reads a `reqwest::Response` body as UTF-8 text within `max_bytes`.
pub(crate) async fn read_response_text_bounded(
    resp: Response,
    max_bytes: usize,
    label: &str,
) -> Result<String, StorageError> {
    let bytes = read_response_bytes_bounded(resp, max_bytes, label).await?;
    String::from_utf8(bytes)
        .map_err(|_| StorageError::BackendUnavailable(format!("{label} is not valid UTF-8")))
}

/// Reads and parses a JSON `reqwest::Response` body within `max_bytes`, returning the
/// deserialized value alongside its observed byte length for cumulative pagination accounting.
///
/// Never embeds raw provider JSON content in error messages.
pub(crate) async fn read_json_bounded<T: DeserializeOwned>(
    resp: Response,
    max_bytes: usize,
    label: &str,
) -> Result<(T, usize), StorageError> {
    let bytes = read_response_bytes_bounded(resp, max_bytes, label).await?;
    let len = bytes.len();
    let parsed = serde_json::from_slice(&bytes)
        .map_err(|_| StorageError::BackendUnavailable(format!("invalid {label} JSON payload")))?;
    Ok((parsed, len))
}

/// Incrementally reads a provider error response body up to `max_bytes`.
///
/// Returns [`BoundedErrorBody::OversizedOrUnavailable`] if `Content-Length` exceeds
/// `max_bytes`, if observed chunks exceed `max_bytes`, or if streaming fails.
pub(crate) async fn read_error_body_bounded(
    mut resp: Response,
    max_bytes: usize,
) -> BoundedErrorBody {
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if let Some(content_len) = resp.content_length()
        && content_len > max_u64
    {
        return BoundedErrorBody::OversizedOrUnavailable;
    }

    let initial_cap = resp
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map_or(0, |len| len.min(max_bytes).min(16 * 1024));
    let mut buf = Vec::with_capacity(initial_cap);

    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = max_bytes.saturating_sub(buf.len());
                if chunk.len() > remaining {
                    return BoundedErrorBody::OversizedOrUnavailable;
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => return BoundedErrorBody::Complete(buf),
            Err(_) => return BoundedErrorBody::OversizedOrUnavailable,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn bounded_reader_enforces_cap_with_and_without_content_length() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or("");
                    if first.contains("/exact ") {
                        let body = "x".repeat(64);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{body}"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if first.contains("/over-cl ") {
                        let body = "y".repeat(128);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: 128\r\nConnection: close\r\n\r\n{body}"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if first.contains("/over-chunked ") {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let chunk = "z".repeat(32);
                        for _ in 0..4 {
                            let frame = format!("{:x}\r\n{chunk}\r\n", chunk.len());
                            if sock.write_all(frame.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                        let _ = sock.write_all(b"0\r\n\r\n").await;
                    } else if first.contains("/err-small ") {
                        let body = r#"{"error":"small"}"#;
                        let resp = format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if first.contains("/err-over ") {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 500 Internal Server Error\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let chunk = "e".repeat(64);
                        for _ in 0..4 {
                            let frame = format!("{:x}\r\n{chunk}\r\n", chunk.len());
                            if sock.write_all(frame.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                        let _ = sock.write_all(b"0\r\n\r\n").await;
                    } else if first.contains("/err-truncated ") {
                        // Send a chunked response that aborts mid-chunk so resp.chunk() returns Err.
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 500 Internal Server Error\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n10\r\npart",
                            )
                            .await;
                    }
                });
            }
        });

        let client = reqwest::Client::new();

        // Exact cap succeeds.
        let resp = client
            .get(format!("http://{addr}/exact"))
            .send()
            .await
            .unwrap();
        let data = read_response_bytes_bounded(resp, 64, "test").await.unwrap();
        assert_eq!(data.len(), 64);

        // Oversized Content-Length fast-fails.
        let resp = client
            .get(format!("http://{addr}/over-cl"))
            .send()
            .await
            .unwrap();
        let err = read_response_bytes_bounded(resp, 64, "test")
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::BackendUnavailable(_)));

        // Chunked stream without Content-Length exceeding cap aborts incrementally.
        let resp = client
            .get(format!("http://{addr}/over-chunked"))
            .send()
            .await
            .unwrap();
        assert!(resp.content_length().is_none());
        let err = read_response_bytes_bounded(resp, 64, "test")
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::BackendUnavailable(_)));

        // Bounded error reader returns Complete under cap and OversizedOrUnavailable over cap.
        let resp = client
            .get(format!("http://{addr}/err-small"))
            .send()
            .await
            .unwrap();
        assert!(matches!(
            read_error_body_bounded(resp, 64).await,
            BoundedErrorBody::Complete(ref b) if b == br#"{"error":"small"}"#
        ));

        let resp = client
            .get(format!("http://{addr}/err-over"))
            .send()
            .await
            .unwrap();
        assert!(matches!(
            read_error_body_bounded(resp, 64).await,
            BoundedErrorBody::OversizedOrUnavailable
        ));

        // Mid-stream transport error must fail closed to OversizedOrUnavailable, never Complete.
        let resp = client
            .get(format!("http://{addr}/err-truncated"))
            .send()
            .await
            .unwrap();
        assert!(matches!(
            read_error_body_bounded(resp, 64).await,
            BoundedErrorBody::OversizedOrUnavailable
        ));

        server.abort();
    }
}
