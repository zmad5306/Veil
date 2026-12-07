-- Phase 5 Story #100: Hierarchical WKEK -> DEK team document pool wrapped keys.
--
-- ZERO-KNOWLEDGE INVARIANT:
-- Stores strictly AEAD-wrapped per-file DEK ciphertexts bound to opaque workspace
-- and resource identifiers — never plaintext filenames, document content, raw
-- workspace keys, or unwrapped document keys.

CREATE TABLE IF NOT EXISTS workspace_wrapped_deks (
    wrapped_dek_id UUID PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    key_version INTEGER NOT NULL CHECK (key_version >= 1),
    wk_version INTEGER NOT NULL CHECK (wk_version >= 1),
    wrap_algorithm TEXT NOT NULL CHECK (
        wrap_algorithm IN ('aes-256-gcm', 'chacha20-poly1305')
    ),
    payload_cipher_suite TEXT NOT NULL CHECK (
        payload_cipher_suite IN ('aes-256-gcm', 'chacha20-poly1305')
    ),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    wrapped_dek_ciphertext BYTEA NOT NULL CHECK (octet_length(wrapped_dek_ciphertext) >= 32),
    integrity_tag BYTEA NOT NULL CHECK (octet_length(integrity_tag) = 16),
    aad_context BYTEA NOT NULL CHECK (octet_length(aad_context) > 0),
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    FOREIGN KEY (workspace_id, resource_id)
        REFERENCES opaque_resources (workspace_id, resource_id) ON DELETE CASCADE,
    UNIQUE (workspace_id, resource_id, key_version),
    CHECK (
        (status = 'active' AND revoked_at IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_workspace_wrapped_deks_resource_active
    ON workspace_wrapped_deks (workspace_id, resource_id, key_version DESC)
    WHERE status = 'active';

CREATE INDEX IF NOT EXISTS idx_workspace_wrapped_deks_workspace_wk_version
    ON workspace_wrapped_deks (workspace_id, wk_version)
    WHERE status = 'active';

CREATE UNIQUE INDEX IF NOT EXISTS uq_opaque_resources_single_manifest_per_workspace
    ON opaque_resources (workspace_id)
    WHERE resource_id IN ('res_workspace_manifest', '__workspace_manifest__');
