-- Summaries sent by mail (broker/src/report.rs), one row per configured report.
CREATE TABLE IF NOT EXISTS report_runs (
    name     TEXT      PRIMARY KEY,
    -- The scheduled time that was last dealt with.
    slot     TIMESTAMP NOT NULL,
    -- What was there then, to say what is new the next time.
    snapshot JSONB     NOT NULL,
    -- NULL before the first one was sent.
    sent_at  TIMESTAMP NULL,
    -- Why the last attempt failed; empty when it did not.
    error    TEXT      NOT NULL DEFAULT ''
);
