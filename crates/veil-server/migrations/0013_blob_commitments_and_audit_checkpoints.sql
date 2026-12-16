-- 0013_blob_commitments_and_audit_checkpoints.sql
-- ADR-005 Pillar 5: Blind-storage ciphertext, writer-role & unified revision commitments
-- and two-phase externally anchored audit-log checkpoints.

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS current_blob_sha256 BYTEA;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_blob_sha256_len;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_blob_sha256_len
    CHECK (current_blob_sha256 IS NULL OR octet_length(current_blob_sha256) = 32);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS prev_blob_sha256 BYTEA;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_prev_blob_sha256_len;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_prev_blob_sha256_len
    CHECK (prev_blob_sha256 IS NULL OR octet_length(prev_blob_sha256) = 32);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS current_revision BIGINT NOT NULL DEFAULT 1;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_revision_pos;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_revision_pos
    CHECK (current_revision >= 1);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_authority_seq BIGINT;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_commitment_authority_seq_pos;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_commitment_authority_seq_pos
    CHECK (commitment_authority_seq IS NULL OR commitment_authority_seq >= 1);

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS fk_opaque_resources_commitment_authority;

ALTER TABLE opaque_resources
    ADD CONSTRAINT fk_opaque_resources_commitment_authority
    FOREIGN KEY (workspace_id, commitment_authority_seq)
    REFERENCES workspace_authority_statements (workspace_id, authority_seq) ON DELETE RESTRICT;

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_signer_user_id TEXT REFERENCES accounts (user_id);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_signer_root_generation BIGINT;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_commitment_root_gen_pos;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_commitment_root_gen_pos
    CHECK (commitment_signer_root_generation IS NULL OR commitment_signer_root_generation >= 1);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_signer_roster_seq BIGINT;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_commitment_roster_seq_pos;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_commitment_roster_seq_pos
    CHECK (commitment_signer_roster_seq IS NULL OR commitment_signer_roster_seq >= 1);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_signer_device_id TEXT REFERENCES device_public_keys (device_id);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_signature_algorithm TEXT;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_commitment_sig_alg;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_commitment_sig_alg
    CHECK (commitment_signature_algorithm IS NULL OR commitment_signature_algorithm IN ('ed25519', 'ed25519-mldsa65'));

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_signature BYTEA;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_commitment_sig_len;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_commitment_sig_len
    CHECK (commitment_signature IS NULL OR octet_length(commitment_signature) = 64);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_pq_signature BYTEA;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_commitment_pq_sig_len;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_commitment_pq_sig_len
    CHECK (commitment_pq_signature IS NULL OR octet_length(commitment_pq_signature) = 3309);

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_commitment_consistency;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_commitment_consistency
    CHECK (
        (
            current_blob_sha256 IS NULL
            AND prev_blob_sha256 IS NULL
            AND commitment_authority_seq IS NULL
            AND commitment_signer_user_id IS NULL
            AND commitment_signer_root_generation IS NULL
            AND commitment_signer_roster_seq IS NULL
            AND commitment_signer_device_id IS NULL
            AND commitment_signature_algorithm IS NULL
            AND commitment_signature IS NULL
            AND commitment_pq_signature IS NULL
        )
        OR (
            current_blob_sha256 IS NOT NULL
            AND prev_blob_sha256 IS NOT NULL
            AND commitment_authority_seq IS NOT NULL
            AND commitment_signer_user_id IS NOT NULL
            AND commitment_signer_root_generation IS NOT NULL
            AND commitment_signer_roster_seq IS NOT NULL
            AND commitment_signer_device_id IS NOT NULL
            AND commitment_signature_algorithm IS NOT NULL
            AND commitment_signature IS NOT NULL
            AND (
                (commitment_signature_algorithm = 'ed25519' AND commitment_pq_signature IS NULL)
                OR (commitment_signature_algorithm = 'ed25519-mldsa65' AND commitment_pq_signature IS NOT NULL)
            )
        )
    );

CREATE TABLE IF NOT EXISTS audit_log_checkpoints (
    checkpoint_id BIGINT PRIMARY KEY CHECK (checkpoint_id >= 1),
    head_seq BIGINT NOT NULL UNIQUE REFERENCES audit_log (seq) ON DELETE RESTRICT,
    head_entry_hash BYTEA NOT NULL CHECK (octet_length(head_entry_hash) = 32),
    prev_checkpoint_hash BYTEA NOT NULL CHECK (octet_length(prev_checkpoint_hash) = 32),
    checkpoint_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(checkpoint_hash) = 32),
    signer_key_id TEXT NOT NULL,
    signature_algorithm TEXT NOT NULL DEFAULT 'ed25519'
        CHECK (signature_algorithm IN ('ed25519', 'ed25519-mldsa65')),
    signature BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    pq_signature BYTEA CHECK (pq_signature IS NULL OR octet_length(pq_signature) = 3309),
    external_anchor_uri TEXT,
    external_anchor_receipt TEXT,
    captured_at TIMESTAMPTZ NOT NULL,
    CHECK (
        (signature_algorithm = 'ed25519' AND pq_signature IS NULL)
        OR (signature_algorithm = 'ed25519-mldsa65' AND pq_signature IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_audit_log_checkpoints_head_seq
    ON audit_log_checkpoints (head_seq DESC);

CREATE INDEX IF NOT EXISTS idx_audit_log_checkpoints_unanchored
    ON audit_log_checkpoints (checkpoint_id ASC)
    WHERE external_anchor_uri IS NULL;
