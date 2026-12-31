-- A flow that goes on is judged again every few hours. The same verdict moves the
-- time of its row instead of adding one, and this finds that row.
CREATE INDEX IF NOT EXISTS idx_audit_verdicts_same
  ON audit_verdicts (policy_uid, dst_pod, src_pod, dst_port, observed_at DESC);
