-- 0012_signed_rosters_and_workspace_authority.sql
-- ADR-005 Pillars 1 & 2: Per-account root signing identities (with root_generation),
-- signed device roster chains, pending_approval device state (#124), signed workspace
-- authority chains, and chained WKEK epoch commitments.

ALTER TABLE device_public_keys
    DROP CONSTRAINT IF EXISTS device_public_keys_status_check;

ALTER TABLE device_public_keys
    DROP CONSTRAINT IF EXISTS chk_device_public_keys_status;

ALTER TABLE device_public_keys
    ADD CONSTRAINT chk_device_public_keys_status
    CHECK (status IN ('pending_approval', 'active', 'revoked'));

ALTER TABLE device_public_keys
    DROP CONSTRAINT IF EXISTS device_public_keys_check;

ALTER TABLE device_public_keys
    DROP CONSTRAINT IF EXISTS chk_device_public_keys_status_revoked_at;

ALTER TABLE device_public_keys
    ADD CONSTRAINT chk_device_public_keys_status_revoked_at
    CHECK (
        (status IN ('pending_approval', 'active') AND revoked_at IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL)
    );

CREATE TABLE IF NOT EXISTS account_root_identities (
    user_id TEXT PRIMARY KEY REFERENCES accounts (user_id) ON DELETE CASCADE,
    root_generation BIGINT NOT NULL DEFAULT 1 CHECK (root_generation >= 1),
    root_signing_pk_ed25519 BYTEA NOT NULL CHECK (octet_length(root_signing_pk_ed25519) = 32),
    signature_algorithm TEXT NOT NULL DEFAULT 'ed25519'
        CHECK (signature_algorithm IN ('ed25519', 'ed25519-mldsa65')),
    pq_signing_pk BYTEA CHECK (pq_signing_pk IS NULL OR octet_length(pq_signing_pk) = 1952),
    current_roster_seq BIGINT NOT NULL DEFAULT 0 CHECK (current_roster_seq >= 0),
    current_roster_hash BYTEA CHECK (current_roster_hash IS NULL OR octet_length(current_roster_hash) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (
        (signature_algorithm = 'ed25519' AND pq_signing_pk IS NULL)
        OR (signature_algorithm = 'ed25519-mldsa65' AND pq_signing_pk IS NOT NULL)
    )
);

CREATE TABLE IF NOT EXISTS device_roster_statements (
    user_id TEXT NOT NULL REFERENCES account_root_identities (user_id) ON DELETE CASCADE,
    root_generation BIGINT NOT NULL DEFAULT 1 CHECK (root_generation >= 1),
    roster_seq BIGINT NOT NULL CHECK (roster_seq >= 1),
    prev_hash BYTEA NOT NULL CHECK (octet_length(prev_hash) = 32),
    statement_hash BYTEA NOT NULL CHECK (octet_length(statement_hash) = 32),
    canonical_payload BYTEA NOT NULL CHECK (octet_length(canonical_payload) > 0),
    signature_algorithm TEXT NOT NULL DEFAULT 'ed25519'
        CHECK (signature_algorithm IN ('ed25519', 'ed25519-mldsa65')),
    signature BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    pq_signature BYTEA CHECK (pq_signature IS NULL OR octet_length(pq_signature) = 3309),
    issued_at TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, root_generation, roster_seq),
    UNIQUE (user_id, root_generation, statement_hash),
    CHECK (
        (signature_algorithm = 'ed25519' AND pq_signature IS NULL)
        OR (signature_algorithm = 'ed25519-mldsa65' AND pq_signature IS NOT NULL)
    )
);

CREATE TABLE IF NOT EXISTS workspace_authority_statements (
    workspace_id TEXT NOT NULL,
    authority_seq BIGINT NOT NULL CHECK (authority_seq >= 1),
    genesis_wk_version INTEGER NOT NULL DEFAULT 1 CHECK (genesis_wk_version >= 1),
    prev_hash BYTEA NOT NULL CHECK (octet_length(prev_hash) = 32),
    authority_statement_hash BYTEA NOT NULL CHECK (octet_length(authority_statement_hash) = 32),
    signer_user_id TEXT NOT NULL REFERENCES accounts (user_id),
    canonical_payload BYTEA NOT NULL CHECK (octet_length(canonical_payload) > 0),
    signature_algorithm TEXT NOT NULL DEFAULT 'ed25519'
        CHECK (signature_algorithm IN ('ed25519', 'ed25519-mldsa65')),
    signature BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    pq_signature BYTEA CHECK (pq_signature IS NULL OR octet_length(pq_signature) = 3309),
    issued_at TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workspace_id, authority_seq),
    UNIQUE (workspace_id, authority_statement_hash),
    CHECK (
        (signature_algorithm = 'ed25519' AND pq_signature IS NULL)
        OR (signature_algorithm = 'ed25519-mldsa65' AND pq_signature IS NOT NULL)
    )
);

CREATE TABLE IF NOT EXISTS workspace_wkek_epoch_commitments (
    workspace_id TEXT NOT NULL,
    wk_version INTEGER NOT NULL CHECK (wk_version >= 1),
    prev_commitment_hash BYTEA NOT NULL CHECK (octet_length(prev_commitment_hash) = 32),
    commitment_hash BYTEA NOT NULL CHECK (octet_length(commitment_hash) = 32),
    authority_seq BIGINT NOT NULL CHECK (authority_seq >= 1),
    authority_statement_hash BYTEA NOT NULL CHECK (octet_length(authority_statement_hash) = 32),
    wkek_key_commitment BYTEA NOT NULL CHECK (octet_length(wkek_key_commitment) = 32),
    recipient_devices_hash BYTEA NOT NULL CHECK (octet_length(recipient_devices_hash) = 32),
    wrap_posture TEXT NOT NULL CHECK (wrap_posture IN ('mixed_classical', 'strict_pq_hybrid')),
    payload_cipher_suite TEXT NOT NULL CHECK (payload_cipher_suite IN ('aes-256-gcm', 'chacha20-poly1305')),
    signer_user_id TEXT NOT NULL REFERENCES accounts (user_id),
    signer_root_generation BIGINT NOT NULL DEFAULT 1 CHECK (signer_root_generation >= 1),
    signer_roster_seq BIGINT NOT NULL DEFAULT 0 CHECK (signer_roster_seq >= 0),
    signer_device_id TEXT REFERENCES device_public_keys (device_id),
    canonical_payload BYTEA NOT NULL CHECK (octet_length(canonical_payload) > 0),
    signature_algorithm TEXT NOT NULL DEFAULT 'ed25519'
        CHECK (signature_algorithm IN ('ed25519', 'ed25519-mldsa65')),
    signature BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    pq_signature BYTEA CHECK (pq_signature IS NULL OR octet_length(pq_signature) = 3309),
    issued_at TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workspace_id, wk_version),
    UNIQUE (workspace_id, commitment_hash),
    FOREIGN KEY (workspace_id, authority_seq)
        REFERENCES workspace_authority_statements (workspace_id, authority_seq) ON DELETE RESTRICT,
    CHECK (
        (signer_device_id IS NULL AND signer_roster_seq = 0)
        OR (signer_device_id IS NOT NULL AND signer_roster_seq >= 1)
    ),
    CHECK (
        (signature_algorithm = 'ed25519' AND pq_signature IS NULL)
        OR (signature_algorithm = 'ed25519-mldsa65' AND pq_signature IS NOT NULL)
    )
);
