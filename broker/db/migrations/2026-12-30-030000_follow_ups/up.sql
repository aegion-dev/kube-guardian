-- Who sees to a finding, until when, and what was said about it
-- (src/follow_ups.rs). One row per finding of a workload that someone took
-- on or commented on; findings nobody touched have none.
CREATE TABLE IF NOT EXISTS follow_ups (
    id            BIGSERIAL PRIMARY KEY,
    cluster_id    VARCHAR   NOT NULL,
    pod_namespace VARCHAR   NOT NULL,
    workload_kind VARCHAR   NOT NULL,
    workload_name VARCHAR   NOT NULL,
    finding_id    VARCHAR   NOT NULL,
    -- As the profile had them last, for lists and for when it is gone.
    title         VARCHAR   NOT NULL,
    severity      VARCHAR   NOT NULL,
    tier          VARCHAR   NULL,
    dimension     VARCHAR   NOT NULL,
    owner         VARCHAR   NOT NULL DEFAULT '',
    due           DATE      NULL,
    ticket_url    VARCHAR   NOT NULL DEFAULT '',
    -- Since when the profile does not have the finding, and whether the check
    -- behind it is known to have run without finding it.
    gone_since    TIMESTAMP NULL,
    gone_checked  BOOLEAN   NOT NULL DEFAULT false,
    -- When a person marked it as done.
    done_at       TIMESTAMP NULL,
    -- When the workload was last known to be there, to the day.
    seen_at       TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    created_at    TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    updated_at    TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    UNIQUE (cluster_id, pod_namespace, workload_kind, workload_name, finding_id)
);

-- Comments, and a line for every change of the above. Only ever added to.
CREATE TABLE IF NOT EXISTS follow_up_entries (
    id           BIGSERIAL PRIMARY KEY,
    follow_up_id BIGINT    NOT NULL REFERENCES follow_ups (id) ON DELETE CASCADE,
    at           TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'utc'),
    -- As the UI reported them.
    author       VARCHAR   NOT NULL,
    kind         VARCHAR   NOT NULL CHECK (kind IN ('comment', 'change')),
    body         VARCHAR   NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_follow_up_entries ON follow_up_entries (follow_up_id, id);
