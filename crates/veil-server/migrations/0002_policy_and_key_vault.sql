-- Phase 1 Stories #18 & #21: RBAC/ABAC policy schema, client X25519 public-key
-- registry, opaque resource index, wrapped-only key envelopes, and
-- tamper-evident hash-chained audit log.
--
-- ZERO-KNOWLEDGE INVARIANT:
-- None of these tables contain columns for plaintext filenames, plaintext
-- document content, or unwrapped symmetric keys.

CREATE TABLE IF NOT EXISTS device_public_keys (
    device_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES accounts (user_id) ON DELETE CASCADE,
    public_key_x25519 BYTEA NOT NULL CHECK (octet_length(public_key_x25519) = 32),
    algorithm TEXT NOT NULL DEFAULT 'x25519' CHECK (algorithm IN ('x25519')),
    trust_posture TEXT NOT NULL DEFAULT 'trusted' CHECK (trust_posture IN ('untrusted', 'trusted', 'managed')),
    label TEXT,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    CHECK (
        (status = 'active' AND revoked_at IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_device_public_keys_user_id
    ON device_public_keys (user_id);
CREATE INDEX IF NOT EXISTS idx_device_public_keys_active_user
    ON device_public_keys (user_id) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS workspace_roles (
    workspace_id TEXT NOT NULL,
    resource_id TEXT NOT NULL DEFAULT '',
    user_id TEXT NOT NULL REFERENCES accounts (user_id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'editor', 'viewer')),
    granted_by TEXT NOT NULL REFERENCES accounts (user_id),
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (workspace_id, resource_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_workspace_roles_workspace_user
    ON workspace_roles (workspace_id, user_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_workspace_roles_user
    ON workspace_roles (user_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS abac_policies (
    rule_id UUID PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    resource_id TEXT,
    effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    priority INTEGER NOT NULL DEFAULT 0,
    conditions_json JSONB NOT NULL,
    capabilities_json JSONB,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by TEXT NOT NULL REFERENCES accounts (user_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abac_policies_workspace
    ON abac_policies (workspace_id, priority DESC) WHERE enabled = TRUE;
CREATE INDEX IF NOT EXISTS idx_abac_policies_resource
    ON abac_policies (workspace_id, resource_id)
    WHERE resource_id IS NOT NULL AND enabled = TRUE;

CREATE TABLE IF NOT EXISTS opaque_resources (
    workspace_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    current_blob_id TEXT NOT NULL,
    current_key_version INTEGER NOT NULL CHECK (current_key_version >= 1),
    classification_tags_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by TEXT NOT NULL REFERENCES accounts (user_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workspace_id, resource_id)
);

CREATE INDEX IF NOT EXISTS idx_opaque_resources_resource_id
    ON opaque_resources (resource_id);

CREATE TABLE IF NOT EXISTS wrapped_key_envelopes (
    envelope_id UUID PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    recipient_user_id TEXT NOT NULL REFERENCES accounts (user_id) ON DELETE CASCADE,
    recipient_device_id TEXT NOT NULL REFERENCES device_public_keys (device_id) ON DELETE CASCADE,
    key_version INTEGER NOT NULL CHECK (key_version >= 1),
    wrap_algorithm TEXT NOT NULL CHECK (
        wrap_algorithm IN (
            'x25519-hkdf-sha256-aes-256-gcm',
            'x25519-hkdf-sha256-chacha20-poly1305'
        )
    ),
    payload_cipher_suite TEXT NOT NULL CHECK (
        payload_cipher_suite IN ('aes-256-gcm', 'chacha20-poly1305')
    ),
    ephemeral_public_key BYTEA NOT NULL CHECK (octet_length(ephemeral_public_key) = 32),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    wrapped_key_ciphertext BYTEA NOT NULL CHECK (octet_length(wrapped_key_ciphertext) >= 32),
    integrity_tag BYTEA NOT NULL CHECK (octet_length(integrity_tag) = 16),
    aad_context BYTEA NOT NULL CHECK (octet_length(aad_context) > 0),
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    FOREIGN KEY (workspace_id, resource_id)
        REFERENCES opaque_resources (workspace_id, resource_id) ON DELETE CASCADE,
    UNIQUE (workspace_id, resource_id, recipient_device_id, key_version),
    CHECK (
        (status = 'active' AND revoked_at IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_wrapped_envelopes_recipient_user
    ON wrapped_key_envelopes (recipient_user_id, workspace_id, resource_id)
    WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_wrapped_envelopes_recipient_device
    ON wrapped_key_envelopes (recipient_device_id)
    WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_wrapped_envelopes_resource_version
    ON wrapped_key_envelopes (workspace_id, resource_id, key_version DESC)
    WHERE status = 'active';

CREATE TABLE IF NOT EXISTS audit_log (
    seq BIGSERIAL PRIMARY KEY,
    event_id UUID NOT NULL UNIQUE,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_user_id TEXT NOT NULL,
    actor_device_id TEXT,
    workspace_id TEXT,
    resource_id TEXT,
    action TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash BYTEA NOT NULL CHECK (octet_length(prev_hash) = 32),
    entry_hash BYTEA NOT NULL CHECK (octet_length(entry_hash) = 32)
);

CREATE INDEX IF NOT EXISTS idx_audit_log_workspace_time
    ON audit_log (workspace_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_actor_time
    ON audit_log (actor_user_id, occurred_at DESC);
