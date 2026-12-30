-- Failures of the compliance report someone asked to accept, and what became
-- of it (src/risk_acceptance.rs). What was asked for is never edited: to
-- change it, one asks again. So an approval is for exactly what is here.
CREATE TABLE IF NOT EXISTS risk_acceptances (
    id            BIGSERIAL PRIMARY KEY,
    cluster_id    VARCHAR   NOT NULL,
    -- Of the workloads it is about, or a node ('*' for all). One of the two.
    pod_namespace VARCHAR   NULL,
    node          VARCHAR   NULL,
    -- Both NULL: every workload of the namespace.
    workload_kind VARCHAR   NULL,
    workload_name VARCHAR   NULL,
    checks        TEXT[]    NOT NULL,
    treatment     VARCHAR   NOT NULL CHECK (treatment IN ('accepted', 'mitigated', 'notApplicable')),
    reason        VARCHAR   NOT NULL,
    mitigations   VARCHAR   NOT NULL DEFAULT '',
    evidence_url  VARCHAR   NOT NULL DEFAULT '',
    owner         VARCHAR   NOT NULL,
    -- The last day it applies.
    expires       DATE      NOT NULL,
    state         VARCHAR   NOT NULL DEFAULT 'requested'
                  CHECK (state IN ('requested', 'approved', 'declined', 'withdrawn', 'revoked')),
    -- As the UI reported them.
    requested_by  VARCHAR   NOT NULL,
    requested_at  TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    -- Who approved it, also once it is revoked.
    approved_by   VARCHAR   NOT NULL DEFAULT '',
    approved_at   TIMESTAMP NULL,
    -- When it was declined, withdrawn or revoked.
    ended_at      TIMESTAMP NULL,
    CHECK ((pod_namespace IS NULL) <> (node IS NULL)),
    CHECK ((workload_kind IS NULL) = (workload_name IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_risk_acceptances_state ON risk_acceptances (cluster_id, state, expires);

-- Comments, and a line for every step. Only ever added to.
CREATE TABLE IF NOT EXISTS risk_acceptance_entries (
    id            BIGSERIAL PRIMARY KEY,
    acceptance_id BIGINT    NOT NULL REFERENCES risk_acceptances (id) ON DELETE CASCADE,
    at            TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    author        VARCHAR   NOT NULL,
    kind          VARCHAR   NOT NULL CHECK (kind IN ('comment', 'change')),
    body          VARCHAR   NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_risk_acceptance_entries ON risk_acceptance_entries (acceptance_id, id);
