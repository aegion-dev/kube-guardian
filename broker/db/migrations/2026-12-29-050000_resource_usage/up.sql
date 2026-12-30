-- What the containers of each running workload used over the stored compute
-- history, and what they request (src/right_sizing.rs). Written anew every
-- hour: one row per workload and container.
CREATE TABLE IF NOT EXISTS resource_usage (
    cluster_id         VARCHAR          NOT NULL DEFAULT 'primary',
    pod_namespace      VARCHAR          NOT NULL,
    workload_kind      VARCHAR          NOT NULL,
    workload_name      VARCHAR          NOT NULL,
    container_name     VARCHAR          NOT NULL,
    -- False: it runs, and there are no samples of it, or not surely all.
    measured           BOOLEAN          NOT NULL,
    -- Running now, and with what: the largest where they differ.
    pods               INTEGER          NOT NULL,
    -- More of the workload's pods, on nodes that measure nothing.
    silent_pods        INTEGER          NOT NULL,
    cpu_request_millis BIGINT,
    cpu_limit_millis   BIGINT,
    mem_request        BIGINT,
    mem_limit          BIGINT,
    -- Time with samples of at least one pod.
    hours              DOUBLE PRECISION NOT NULL,
    -- Of the averages over five minutes, of the busiest pod.
    cpu_p95_millis     DOUBLE PRECISION NOT NULL,
    cpu_peak_millis    DOUBLE PRECISION NOT NULL,
    mem_peak           BIGINT           NOT NULL,
    oom_kills          BIGINT           NOT NULL,
    -- The largest memory limit it had when it was killed for want of memory.
    oom_limit          BIGINT,
    throttled_ratio    DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (cluster_id, pod_namespace, workload_kind, workload_name, container_name)
);

-- When that was last done, and when it last failed.
CREATE TABLE IF NOT EXISTS resource_usage_pass (
    cluster_id  VARCHAR   PRIMARY KEY,
    computed_at TIMESTAMP,
    failed_at   TIMESTAMP
);
