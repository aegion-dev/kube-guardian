-- Roles made in the UI (broker/src/ui_roles.rs). One row per change, so it
-- also says who gave what to whom: the newest of a name is what counts, and
-- one without a role removed it.
CREATE TABLE IF NOT EXISTS ui_roles (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    role JSONB,
    changed_by TEXT NOT NULL,
    changed_at TIMESTAMP NOT NULL DEFAULT timezone('UTC', NOW())
);
CREATE INDEX IF NOT EXISTS idx_ui_roles_name ON ui_roles (name, id DESC);
