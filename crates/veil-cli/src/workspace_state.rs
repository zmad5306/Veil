//! Owner-only local opaque workspace mount metadata persisted under
//! `<config-dir>/workspaces/<workspace-id>.json`.
//!
//! # Zero-Knowledge Invariant
//! Persists ONLY opaque workspace/resource/blob identifiers and an optional
//! X25519-wrapped WKEK envelope awaiting initial server publication (if a
//! workspace was initialized prior to role assignment). NEVER stores raw
//! symmetric keys, plaintext workspace display names, or document filenames.

use core::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use veil_core::WorkspaceId;

use crate::client::WrappedEnvelopeInputDto;
use crate::error::CliError;
use crate::session::{SessionStore, ensure_secure_dir, write_secure_file_atomic};

/// Subdirectory under `<config-dir>` storing opaque local workspace mount records.
pub const WORKSPACES_SUBDIR: &str = "workspaces";

/// Current schema version for local opaque workspace mount records.
pub const WORKSPACE_STATE_VERSION: u16 = 1;

/// Opaque local workspace mount state persisted with `0o600` permissions.
#[derive(Clone, Serialize, Deserialize)]
pub struct LocalWorkspaceState {
    /// Schema format version (`WORKSPACE_STATE_VERSION`).
    pub version: u16,
    /// Opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    pub workspace_id: String,
    /// Canonical opaque resource identifier for the workspace manifest envelope.
    pub manifest_resource_id: String,
    /// Optional opaque blob identifier for the workspace manifest on blind storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_blob_id: Option<String>,
    /// UTC timestamp when this workspace was locally mounted.
    pub mounted_at: DateTime<Utc>,
    /// Optional batch of X25519-wrapped WKEK envelopes (across all active enrolled devices)
    /// awaiting server publication once an administrator assigns the creator's workspace role.
    /// Strictly wrapped ciphertext; cleared immediately once published to `veil-server`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_wkek_envelopes: Vec<WrappedEnvelopeInputDto>,
}

impl fmt::Debug for LocalWorkspaceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalWorkspaceState")
            .field("version", &self.version)
            .field("workspace_id", &self.workspace_id)
            .field("manifest_resource_id", &self.manifest_resource_id)
            .field("manifest_blob_id", &self.manifest_blob_id)
            .field("mounted_at", &self.mounted_at)
            .field(
                "pending_wkek_envelopes",
                &format!(
                    "[REDACTED; {} envelope(s)]",
                    self.pending_wkek_envelopes.len()
                ),
            )
            .finish()
    }
}

/// Manages local opaque workspace mount records under `<config-dir>/workspaces/`.
#[derive(Debug, Clone)]
pub struct WorkspaceStateStore {
    workspaces_dir: PathBuf,
}

impl WorkspaceStateStore {
    /// Creates a [`WorkspaceStateStore`] anchored beneath `session_store.config_dir()`.
    #[must_use]
    pub fn from_session_store(session_store: &SessionStore) -> Self {
        Self {
            workspaces_dir: session_store.config_dir().join(WORKSPACES_SUBDIR),
        }
    }

    /// Returns the filesystem path for a validated opaque [`WorkspaceId`].
    #[must_use]
    pub fn state_path(&self, workspace_id: &WorkspaceId) -> PathBuf {
        self.workspaces_dir
            .join(format!("{}.json", workspace_id.as_str()))
    }

    /// Returns the workspaces state directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.workspaces_dir
    }

    /// Persists `state` atomically with owner-only `0o600` permissions.
    pub fn save(
        &self,
        workspace_id: &WorkspaceId,
        state: &LocalWorkspaceState,
    ) -> Result<(), CliError> {
        ensure_secure_dir(&self.workspaces_dir)?;
        let bytes = serde_json::to_vec_pretty(state).map_err(|_| {
            CliError::Serialization("failed to encode local workspace mount state".to_owned())
        })?;
        write_secure_file_atomic(&self.state_path(workspace_id), &bytes)
    }

    /// Loads an existing local workspace mount record if present.
    pub fn load_optional(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Option<LocalWorkspaceState>, CliError> {
        let path = self.state_path(workspace_id);
        let raw = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(CliError::Io(err)),
        };

        let state: LocalWorkspaceState = serde_json::from_slice(&raw).map_err(|_| {
            CliError::Serialization("local workspace mount state file is malformed".to_owned())
        })?;
        if state.version != WORKSPACE_STATE_VERSION {
            return Err(CliError::Config(format!(
                "unsupported local workspace state version {}",
                state.version
            )));
        }
        Ok(Some(state))
    }
}
