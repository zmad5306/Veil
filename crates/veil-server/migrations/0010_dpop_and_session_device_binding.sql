-- 0010_dpop_and_session_device_binding.sql
-- ADR-005 Pillar 3: Per-device Ed25519 DPoP public keys, session-device binding,
-- and multi-replica DPoP nonce replay cache.

ALTER TABLE device_public_keys
    ADD COLUMN IF NOT EXISTS public_key_ed25519 BYTEA;

ALTER TABLE device_public_keys
    DROP CONSTRAINT IF EXISTS chk_device_public_keys_ed25519_len;

ALTER TABLE device_public_keys
    ADD CONSTRAINT chk_device_public_keys_ed25519_len
    CHECK (public_key_ed25519 IS NULL OR octet_length(public_key_ed25519) = 32);

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS device_id TEXT REFERENCES device_public_keys (device_id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_sessions_device_id
    ON sessions (device_id)
    WHERE device_id IS NOT NULL AND revoked_at IS NULL;

-- dpop_seen_nonces.device_id intentionally omits an FK to device_public_keys
-- (matching 0003_ephemeral_exchange_sessions.sql:9) because POST /v1/devices/enroll
-- records pre-enrollment self-PoP nonces before device_public_keys insertion,
-- and rows expire automatically within 120s.
CREATE TABLE IF NOT EXISTS dpop_seen_nonces (
    device_id TEXT NOT NULL,
    nonce_hash BYTEA NOT NULL CHECK (octet_length(nonce_hash) = 32),
    expires_at TIMESTAMPTZ NOT NULL,
    seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (device_id, nonce_hash)
);

CREATE INDEX IF NOT EXISTS idx_dpop_seen_nonces_expires_at
    ON dpop_seen_nonces (expires_at);
