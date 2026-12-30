-- Image scans posted by CI (src/ci_scans.rs), one row per scan. Kept apart
-- from image_vulnerabilities on purpose: nothing that tiers, alerts on or
-- scores a running workload reads this table, so a CI token cannot change
-- what kguardian says about what runs. Bounded at ingest (per repository and
-- in total) and by age.
CREATE TABLE IF NOT EXISTS ci_scans (
    id               BIGSERIAL PRIMARY KEY,
    received_at      TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    image            VARCHAR   NOT NULL,           -- as given to the scanner
    repository       VARCHAR   NOT NULL,           -- as images.repository
    digest           VARCHAR   NULL,               -- index or manifest digest
    manifest_digest  VARCHAR   NULL,
    platform         VARCHAR   NULL,
    distro           VARCHAR   NULL,
    distro_eol       BOOLEAN   NOT NULL,
    distro_unknown   BOOLEAN   NOT NULL,           -- OS packages not checked
    scanner          VARCHAR   NOT NULL,
    scanner_version  VARCHAR   NULL,
    database_built   VARCHAR   NULL,
    ignored          BIGINT    NOT NULL,           -- hidden by ignore rules
    not_fixed        BIGINT    NOT NULL,           -- left out by --only-fixed
    fail_on          VARCHAR   NULL,
    gate             VARCHAR   NULL,               -- pass | fail | unknown
    run_url          VARCHAR   NULL,
    run_ref          VARCHAR   NULL,
    run_commit       VARCHAR   NULL,
    critical         INTEGER   NOT NULL,
    high             INTEGER   NOT NULL,
    medium           INTEGER   NOT NULL,
    low              INTEGER   NOT NULL,
    none             INTEGER   NOT NULL,
    unknown          INTEGER   NOT NULL,
    kev              INTEGER   NOT NULL,
    findings         JSONB     NOT NULL,           -- the worst ones, capped
    findings_omitted INTEGER   NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ci_scans_repository ON ci_scans (repository, id DESC);
CREATE INDEX IF NOT EXISTS idx_ci_scans_received_at ON ci_scans (received_at);
