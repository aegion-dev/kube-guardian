-- The packages a scanner could not look up, {"total", "packages": [{name, version,
-- why}]}. NULL: the source does not say.
ALTER TABLE vuln_sources ADD COLUMN not_compared JSONB;
