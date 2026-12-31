-- A flow that goes on is judged again every few hours. The same verdict moves the
-- time of its row instead of adding one. Which flow a row is about takes the
-- address of the other side: it has no name if that is no pod.
ALTER TABLE audit_verdicts ADD COLUMN peer_ip VARCHAR;
CREATE INDEX IF NOT EXISTS idx_audit_verdicts_same
  ON audit_verdicts (policy_uid, peer_ip, dst_port, observed_at DESC);
