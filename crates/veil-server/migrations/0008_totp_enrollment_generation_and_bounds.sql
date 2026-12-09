-- Daybreak Security Hardening (Story #159): Atomic TOTP enrollment generation,
-- pending-enrollment session/TTL binding, and bounded-retention/pagination indexes.
--
-- ZERO-KNOWLEDGE INVARIANT:
-- Stores strictly monotonic generation counters, timestamps, session UUID references,
-- and B-tree indexes — never plaintext TOTP seeds, passwords, filenames, or raw keys.

ALTER TABLE totp_enrollments
    ADD COLUMN IF NOT EXISTS enrollment_generation BIGINT NOT NULL DEFAULT 1
    CHECK (enrollment_generation >= 1);

ALTER TABLE totp_enrollments
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

ALTER TABLE totp_enrollments
    ADD COLUMN IF NOT EXISTS enrolled_by_session_id UUID
    REFERENCES sessions (session_id) ON DELETE SET NULL;

ALTER TABLE totp_enrollments
    ADD COLUMN IF NOT EXISTS pending_expires_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_sessions_user_created
    ON sessions (user_id, created_at DESC, session_id DESC);

CREATE INDEX IF NOT EXISTS idx_ephemeral_exchange_sessions_active
    ON ephemeral_exchange_sessions (expires_at)
    WHERE consumed_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_ephemeral_exchange_sessions_user_expires
    ON ephemeral_exchange_sessions (user_id, expires_at);

CREATE INDEX IF NOT EXISTS idx_totp_enrollments_pending_session
    ON totp_enrollments (enrolled_by_session_id)
    WHERE enrolled_by_session_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_device_public_keys_user_enrolled
    ON device_public_keys (user_id, enrolled_at ASC, device_id ASC);

