-- 0014_document_edit_leases.sql
-- Story #194: Zero-knowledge advisory edit leases storing strictly opaque
-- identifiers, a random lease token, and UTC timestamps.

CREATE TABLE IF NOT EXISTS document_edit_leases (
    workspace_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    holder_user_id TEXT NOT NULL REFERENCES accounts (user_id) ON DELETE CASCADE,
    holder_device_id TEXT NOT NULL REFERENCES device_public_keys (device_id) ON DELETE CASCADE,
    lease_token TEXT NOT NULL CHECK (char_length(lease_token) > 0),
    acquired_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (workspace_id, resource_id),
    FOREIGN KEY (workspace_id, resource_id)
        REFERENCES opaque_resources (workspace_id, resource_id) ON DELETE CASCADE,
    CONSTRAINT chk_document_edit_leases_non_manifest_resource
        CHECK (resource_id NOT IN ('res_workspace_manifest', '__workspace_manifest__')),
    CONSTRAINT chk_document_edit_leases_expiry_after_acquired
        CHECK (expires_at > acquired_at)
);

CREATE INDEX IF NOT EXISTS idx_document_edit_leases_expires_at
    ON document_edit_leases (expires_at);

CREATE INDEX IF NOT EXISTS idx_document_edit_leases_holder_user
    ON document_edit_leases (holder_user_id);

CREATE INDEX IF NOT EXISTS idx_document_edit_leases_holder_device
    ON document_edit_leases (holder_device_id);
