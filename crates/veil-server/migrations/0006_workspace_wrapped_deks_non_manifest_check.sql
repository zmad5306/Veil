-- Phase 5 follow-up: Enforce at the database layer that `workspace_wrapped_deks`
-- never stores a workspace manifest resource (`res_workspace_manifest` or legacy
-- `__workspace_manifest__`), which must strictly use per-device X25519 envelopes
-- in `wrapped_key_envelopes`.
--
-- Additive migration so both fresh and already-migrated PostgreSQL databases
-- upgrade cleanly.

ALTER TABLE workspace_wrapped_deks
    DROP CONSTRAINT IF EXISTS chk_workspace_wrapped_deks_non_manifest_resource;

ALTER TABLE workspace_wrapped_deks
    ADD CONSTRAINT chk_workspace_wrapped_deks_non_manifest_resource
    CHECK (resource_id NOT IN ('res_workspace_manifest', '__workspace_manifest__'));
