//! Runtime-agnostic async future and opaque `application/octet-stream` byte-stream primitives.
//!
//! All storage operations treat encrypted payloads strictly as raw binary byte
//! streams (`application/octet-stream`), bypassing any filename, extension, or
//! document-schema awareness at the storage layer (HLR §2, §6).

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::VecDeque;

use crate::StorageError;

/// Canonical MIME content type enforced for every opaque encrypted blob stream.
pub const BLOB_CONTENT_TYPE: &str = "application/octet-stream";

/// Object-safe, `Send` boxed future returned by async [`crate::StorageBackend`] operations.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Asynchronous source of raw ciphertext byte chunks (`application/octet-stream`).
///
/// Drivers and callers can implement this trait to stream arbitrarily large
/// encrypted blobs without buffering entire documents in contiguous memory.
pub trait AsyncByteStream: Send {
    /// Attempts to pull the next chunk of opaque ciphertext bytes from the stream.
    ///
    /// Returns:
    /// - `Poll::Pending` when no chunk is currently available and the task waker
    ///   has been registered for notification.
    /// - `Poll::Ready(Some(Ok(chunk)))` for the next ciphertext chunk.
    /// - `Poll::Ready(Some(Err(err)))` if reading the stream failed.
    /// - `Poll::Ready(None)` when the stream has reached EOF.
    fn poll_next_chunk(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Vec<u8>, StorageError>>>;
}

/// Boxed, `Send` opaque ciphertext byte stream (`application/octet-stream`).
pub struct BlobStream {
    inner: Pin<Box<dyn AsyncByteStream + 'static>>,
}

impl BlobStream {
    /// Creates an empty ciphertext byte stream (0 bytes).
    #[must_use]
    pub fn empty() -> Self {
        Self::from_chunks(std::iter::empty::<Vec<u8>>())
    }

    /// Creates a stream yielding a single contiguous ciphertext buffer.
    #[must_use]
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        let data = bytes.into();
        if data.is_empty() {
            Self::empty()
        } else {
            Self::from_chunks(std::iter::once(data))
        }
    }

    /// Creates a stream splitting `bytes` into deterministic fixed-size chunks.
    ///
    /// A `chunk_size` of `0` is clamped to `1` to prevent invalid zero-sized slices.
    #[must_use]
    pub fn from_bytes_chunked(bytes: &[u8], chunk_size: usize) -> Self {
        let size = chunk_size.max(1);
        let chunks: Vec<Vec<u8>> = bytes.chunks(size).map(<[u8]>::to_vec).collect();
        Self::from_chunks(chunks)
    }

    /// Creates a stream from an iterator of raw byte chunks.
    #[must_use]
    pub fn from_chunks<I, B>(chunks: I) -> Self
    where
        I: IntoIterator<Item = B>,
        B: Into<Vec<u8>>,
    {
        let queue: VecDeque<Result<Vec<u8>, StorageError>> = chunks
            .into_iter()
            .map(Into::into)
            .filter(|chunk| !chunk.is_empty())
            .map(Ok)
            .collect();
        Self::from_stream(QueueByteStream { queue })
    }

    /// Creates a stream from an iterator of fallible chunks (useful for testing
    /// mid-stream read errors and atomic write rollback).
    #[must_use]
    pub fn from_fallible_chunks<I>(chunks: I) -> Self
    where
        I: IntoIterator<Item = Result<Vec<u8>, StorageError>>,
    {
        let queue: VecDeque<Result<Vec<u8>, StorageError>> = chunks.into_iter().collect();
        Self::from_stream(QueueByteStream { queue })
    }

    /// Wraps any custom [`AsyncByteStream`] implementation.
    #[must_use]
    pub fn from_stream<S>(stream: S) -> Self
    where
        S: AsyncByteStream + 'static,
    {
        Self {
            inner: Box::pin(stream),
        }
    }

    /// Returns the enforced MIME content type (`application/octet-stream`).
    #[must_use]
    pub const fn content_type(&self) -> &'static str {
        BLOB_CONTENT_TYPE
    }

    /// Polls for the next ciphertext byte chunk.
    pub fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Vec<u8>, StorageError>>> {
        self.inner.as_mut().poll_next_chunk(cx)
    }

    /// Asynchronously reads the next chunk of ciphertext bytes from the stream.
    pub async fn next_chunk(&mut self) -> Option<Result<Vec<u8>, StorageError>> {
        poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }

    /// Consumes the stream and collects all ciphertext bytes into a single buffer.
    ///
    /// Fails immediately if any chunk yields a [`StorageError`]. For untrusted
    /// storage backends, prefer [`Self::collect_bounded`] to cap memory growth.
    pub async fn collect_all(mut self) -> Result<Vec<u8>, StorageError> {
        let mut buffer = Vec::new();
        while let Some(chunk) = self.next_chunk().await {
            buffer.extend_from_slice(&chunk?);
        }
        Ok(buffer)
    }

    /// Consumes the stream into a contiguous ciphertext buffer, aborting immediately
    /// with [`StorageError::StreamError`] if incoming chunks would exceed `max_bytes`.
    ///
    /// Provides defense-in-depth against compromised or corrupted storage backends
    /// streaming unbounded payloads.
    pub async fn collect_bounded(mut self, max_bytes: usize) -> Result<Vec<u8>, StorageError> {
        let mut buffer = Vec::new();
        while let Some(chunk) = self.next_chunk().await {
            let chunk = chunk?;
            let remaining = max_bytes.saturating_sub(buffer.len());
            if chunk.len() > remaining {
                return Err(StorageError::StreamError(format!(
                    "opaque byte stream exceeded maximum allowed size of {max_bytes} byte(s)"
                )));
            }
            buffer.extend_from_slice(&chunk);
        }
        Ok(buffer)
    }
}

impl fmt::Debug for BlobStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobStream")
            .field("content_type", &BLOB_CONTENT_TYPE)
            .finish_non_exhaustive()
    }
}

impl From<Vec<u8>> for BlobStream {
    fn from(bytes: Vec<u8>) -> Self {
        Self::from_bytes(bytes)
    }
}

impl From<&[u8]> for BlobStream {
    fn from(bytes: &[u8]) -> Self {
        Self::from_bytes(bytes.to_vec())
    }
}

struct QueueByteStream {
    queue: VecDeque<Result<Vec<u8>, StorageError>>,
}

impl AsyncByteStream for QueueByteStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Vec<u8>, StorageError>>> {
        Poll::Ready(self.queue.pop_front())
    }
}

#[cfg(test)]
mod tests {
    use core::task::Waker;

    use super::*;

    fn poll_ready<F: Future>(future: F) -> F::Output {
        let mut cx = Context::from_waker(Waker::noop());
        let mut future = std::pin::pin!(future);
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(val) => val,
            Poll::Pending => panic!("expected immediately ready future in unit test"),
        }
    }

    #[test]
    fn blob_stream_collects_chunked_and_empty_payloads() {
        let empty = BlobStream::empty();
        assert_eq!(empty.content_type(), "application/octet-stream");
        assert_eq!(poll_ready(empty.collect_all()).unwrap(), Vec::<u8>::new());

        let mut chunked = BlobStream::from_bytes_chunked(b"0123456789", 4);
        assert_eq!(
            poll_ready(chunked.next_chunk()).unwrap().unwrap(),
            b"0123".to_vec()
        );
        assert_eq!(
            poll_ready(chunked.next_chunk()).unwrap().unwrap(),
            b"4567".to_vec()
        );
        assert_eq!(
            poll_ready(chunked.next_chunk()).unwrap().unwrap(),
            b"89".to_vec()
        );
        assert!(poll_ready(chunked.next_chunk()).is_none());

        // Zero chunk size is clamped safely to 1 byte per chunk.
        let clamped = BlobStream::from_bytes_chunked(b"ab", 0);
        assert_eq!(poll_ready(clamped.collect_all()).unwrap(), b"ab");

        // Debug representation stays opaque without dumping raw bytes.
        let debug_str = format!("{:?}", BlobStream::from_bytes(b"secret".to_vec()));
        assert!(debug_str.contains("application/octet-stream"));
        assert!(!debug_str.contains("secret"));
    }

    #[test]
    fn blob_stream_propagates_mid_stream_error() {
        let stream = BlobStream::from_fallible_chunks([
            Ok(b"chunk-1".to_vec()),
            Err(StorageError::StreamError("connection reset".to_owned())),
            Ok(b"chunk-2".to_vec()),
        ]);

        let err = poll_ready(stream.collect_all()).unwrap_err();
        assert_eq!(
            err,
            StorageError::StreamError("connection reset".to_owned())
        );
    }

    #[test]
    fn blob_stream_collect_bounded_enforces_exact_byte_cap() {
        // Exact boundary succeeds.
        let exact = BlobStream::from_bytes_chunked(b"0123456789", 4);
        assert_eq!(
            poll_ready(exact.collect_bounded(10)).unwrap(),
            b"0123456789"
        );

        // One byte over cap fails immediately with StreamError.
        let over = BlobStream::from_bytes_chunked(b"0123456789", 4);
        let err = poll_ready(over.collect_bounded(9)).unwrap_err();
        assert!(matches!(err, StorageError::StreamError(msg) if msg.contains("9 byte(s)")));

        // Zero cap allows empty stream and rejects any non-empty chunk.
        assert_eq!(
            poll_ready(BlobStream::empty().collect_bounded(0)).unwrap(),
            Vec::<u8>::new()
        );
        assert!(matches!(
            poll_ready(BlobStream::from_bytes(b"x".to_vec()).collect_bounded(0)),
            Err(StorageError::StreamError(_))
        ));
    }
}
