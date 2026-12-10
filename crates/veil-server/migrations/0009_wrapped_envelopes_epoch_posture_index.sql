-- Daybreak Security Hardening (Story #160): Non-partial covering index for
-- `summarize_envelope_epoch_posture` queries on manifest and document opens so
-- Postgres serves epoch-only wrap-posture lookups without scanning historical epochs.
--
-- ZERO-KNOWLEDGE INVARIANT:
-- Indexes only opaque workspace/resource identifiers, integer key_version,
-- envelope status, and wrap_algorithm — never filenames, plaintext, or raw keys.

CREATE INDEX IF NOT EXISTS idx_wrapped_envelopes_epoch_posture
    ON wrapped_key_envelopes (workspace_id, resource_id, key_version)
    INCLUDE (status, wrap_algorithm);
