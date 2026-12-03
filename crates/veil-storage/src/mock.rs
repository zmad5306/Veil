//! Deterministic in-memory mock storage backend for unit and integration testing.
//!
//! Story #25 extends this mock with async `StorageBackend` and synthetic
//! `watch_sync_state` event injection, and Story #26 adds the Nextcloud driver.

use std::collections::BTreeMap;

use crate::{BlobId, BlobMetadata, StorageBackend, StorageError, VersionToken};

#[derive(Debug, Clone)]
struct StoredEntry {
    ciphertext: Vec<u8>,
    revision: u64,
}

/// Deterministic, purely in-memory opaque blob store for offline and unit tests.
#[derive(Debug, Default)]
pub struct InMemoryBlobStore {
    entries: BTreeMap<BlobId, StoredEntry>,
}

impl InMemoryBlobStore {
    /// Creates an empty in-memory blind blob store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl StorageBackend for InMemoryBlobStore {
    fn get_blob(&self, id: &BlobId) -> Result<(Vec<u8>, BlobMetadata), StorageError> {
        let entry = self
            .entries
            .get(id)
            .ok_or_else(|| StorageError::NotFound(id.as_str().to_owned()))?;
        let meta = BlobMetadata {
            id: id.clone(),
            size_bytes: u64::try_from(entry.ciphertext.len()).unwrap_or(u64::MAX),
            version: VersionToken(format!("v{}", entry.revision)),
        };
        Ok((entry.ciphertext.clone(), meta))
    }

    fn put_blob_atomic(
        &mut self,
        id: BlobId,
        ciphertext: Vec<u8>,
        expected_version: Option<&VersionToken>,
    ) -> Result<BlobMetadata, StorageError> {
        let next_revision = match (self.entries.get(&id), expected_version) {
            (None, None) => 1,
            (None, Some(expected)) => {
                return Err(StorageError::Conflict {
                    blob_id: id.as_str().to_owned(),
                    expected: Some(expected.as_str().to_owned()),
                    actual: None,
                });
            }
            (Some(existing), None) => existing.revision.saturating_add(1),
            (Some(existing), Some(expected)) => {
                let current_token = format!("v{}", existing.revision);
                if expected.as_str() != current_token {
                    return Err(StorageError::Conflict {
                        blob_id: id.as_str().to_owned(),
                        expected: Some(expected.as_str().to_owned()),
                        actual: Some(current_token),
                    });
                }
                existing.revision.saturating_add(1)
            }
        };

        let size_bytes = u64::try_from(ciphertext.len()).unwrap_or(u64::MAX);
        self.entries.insert(
            id.clone(),
            StoredEntry {
                ciphertext,
                revision: next_revision,
            },
        );

        Ok(BlobMetadata {
            id,
            size_bytes,
            version: VersionToken(format!("v{next_revision}")),
        })
    }

    fn delete_blob(&mut self, id: &BlobId) -> Result<(), StorageError> {
        self.entries
            .remove(id)
            .map(|_| ())
            .ok_or_else(|| StorageError::NotFound(id.as_str().to_owned()))
    }

    fn list_blobs(&self) -> Result<Vec<BlobMetadata>, StorageError> {
        Ok(self
            .entries
            .iter()
            .map(|(id, entry)| BlobMetadata {
                id: id.clone(),
                size_bytes: u64::try_from(entry.ciphertext.len()).unwrap_or(u64::MAX),
                version: VersionToken(format!("v{}", entry.revision)),
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_get_update_and_delete_blob_round_trip() {
        let mut store = InMemoryBlobStore::new();
        let id = BlobId::new("opaque_blob_001").unwrap();

        let meta_v1 = store
            .put_blob_atomic(id.clone(), b"ciphertext-v1".to_vec(), None)
            .unwrap();
        assert_eq!(meta_v1.version, VersionToken("v1".to_owned()));

        let (bytes, fetched) = store.get_blob(&id).unwrap();
        assert_eq!(bytes, b"ciphertext-v1");
        assert_eq!(fetched, meta_v1);

        let meta_v2 = store
            .put_blob_atomic(
                id.clone(),
                b"ciphertext-v2".to_vec(),
                Some(&meta_v1.version),
            )
            .unwrap();
        assert_eq!(meta_v2.version, VersionToken("v2".to_owned()));

        // Stale version must fail with Conflict
        let conflict =
            store.put_blob_atomic(id.clone(), b"stale-write".to_vec(), Some(&meta_v1.version));
        assert!(matches!(conflict, Err(StorageError::Conflict { .. })));

        assert_eq!(store.list_blobs().unwrap().len(), 1);
        store.delete_blob(&id).unwrap();
        assert_eq!(store.list_blobs().unwrap(), Vec::new());
    }
}
