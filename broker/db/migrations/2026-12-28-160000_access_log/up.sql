-- Who read a report, exported something, changed something or was refused
-- (src/access_log.rs). Repeats within five minutes are one row with a count.
-- Pruned by age. Off unless ACCESS_LOG_ENABLED.
CREATE TABLE IF NOT EXISTS access_log (
    id            BIGSERIAL PRIMARY KEY,
    bucket        BIGINT    NOT NULL,   -- unix time / 300, or 2^40 + the day
    first_at      TIMESTAMP NOT NULL,
    last_at       TIMESTAMP NOT NULL,
    count         BIGINT    NOT NULL,
    action        VARCHAR   NOT NULL,   -- view, export, change, refused, lost
    method        VARCHAR   NOT NULL,
    route         VARCHAR   NOT NULL,
    target        VARCHAR   NOT NULL,   -- '' when the caller had no valid token
    status        INTEGER   NOT NULL,   -- 499: the caller hung up
    credential    VARCHAR   NOT NULL,   -- which token, never the token
    reported_user VARCHAR   NOT NULL,   -- as the frontend said, not verified
    client        VARCHAR   NOT NULL,
    UNIQUE (bucket, action, method, route, target, status, credential, reported_user, client)
);
CREATE INDEX IF NOT EXISTS idx_access_log_last_at ON access_log (last_at);
