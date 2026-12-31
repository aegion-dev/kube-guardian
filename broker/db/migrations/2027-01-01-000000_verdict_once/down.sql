DROP INDEX IF EXISTS idx_audit_verdicts_same;
ALTER TABLE audit_verdicts DROP COLUMN peer_ip;
