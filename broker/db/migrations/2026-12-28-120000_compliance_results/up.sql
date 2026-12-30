-- The compliance checks of a workload's latest profile (broker/src/compliance.rs).
-- NULL until the profile is computed again; the report counts that as unknown.
ALTER TABLE workload_profile_latest ADD COLUMN IF NOT EXISTS compliance JSONB NULL;
