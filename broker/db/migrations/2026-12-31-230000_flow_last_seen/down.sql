ALTER TABLE pod_traffic RESET (fillfactor);
ALTER TABLE pod_traffic DROP COLUMN IF EXISTS last_seen;
