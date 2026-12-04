-- Phase 1 Stories #19 & #22: Multi-replica persistent ephemeral key-exchange
-- sessions with hashed anti-replay nonces and atomic single-use consumption.

CREATE TABLE IF NOT EXISTS ephemeral_exchange_sessions (
    exchange_session_id UUID PRIMARY KEY,
    retrieval_nonce_hash BYTEA NOT NULL,
    user_id TEXT NOT NULL REFERENCES accounts (user_id) ON DELETE CASCADE,
    session_id UUID NOT NULL REFERENCES sessions (session_id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_ephemeral_exchange_sessions_expires_at
    ON ephemeral_exchange_sessions (expires_at);

CREATE INDEX IF NOT EXISTS idx_ephemeral_exchange_sessions_user_session
    ON ephemeral_exchange_sessions (user_id, session_id);
