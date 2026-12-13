-- 0011_stale_wkek_epoch_enforcement.sql
-- ADR-005 Pillar 4: Workspace WKEK epoch stale state on device/account/member/envelope revocation.

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS wkek_epoch_status TEXT NOT NULL DEFAULT 'active';

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_wkek_epoch_status;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_wkek_epoch_status
    CHECK (wkek_epoch_status IN ('active', 'stale'));

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS wkek_stale_reason TEXT;

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS wkek_stale_since TIMESTAMPTZ;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_wkek_stale_consistency;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_wkek_stale_consistency
    CHECK (
        (wkek_epoch_status = 'active' AND wkek_stale_reason IS NULL AND wkek_stale_since IS NULL)
        OR (wkek_epoch_status = 'stale' AND wkek_stale_reason IS NOT NULL AND wkek_stale_since IS NOT NULL)
    );

CREATE INDEX IF NOT EXISTS idx_opaque_resources_stale_wkek
    ON opaque_resources (workspace_id)
    WHERE wkek_epoch_status = 'stale'
      AND resource_id IN ('res_workspace_manifest', '__workspace_manifest__');
