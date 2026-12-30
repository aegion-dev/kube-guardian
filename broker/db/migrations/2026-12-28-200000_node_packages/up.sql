-- What is installed on the nodes themselves (src/node_packages.rs). Nodes made
-- from one image have the same packages, so each list is stored, and compared
-- with the vulnerability database, once.
CREATE TABLE IF NOT EXISTS node_package_lists (
    id         VARCHAR(64) PRIMARY KEY,
    packages   JSONB     NOT NULL,
    total      BIGINT    NOT NULL,
    -- Those without a package URL.
    not_compared BIGINT  NOT NULL,
    seen_at    TIMESTAMP NOT NULL,
    -- NULL until it was compared.
    matched_at TIMESTAMP,
    db_built   TIMESTAMP,
    scanner    VARCHAR,
    counts     JSONB,
    findings   JSONB
);

CREATE TABLE IF NOT EXISTS node_packages (
    cluster_id VARCHAR   NOT NULL,
    node_name  VARCHAR   NOT NULL,
    os         JSONB     NOT NULL,
    kernel     VARCHAR   NOT NULL,
    source     VARCHAR   NOT NULL,
    complete   BOOLEAN   NOT NULL,
    reason     VARCHAR   NOT NULL,
    list_id    VARCHAR(64) NOT NULL REFERENCES node_package_lists (id),
    updated_at TIMESTAMP NOT NULL,
    PRIMARY KEY (cluster_id, node_name)
);

CREATE INDEX IF NOT EXISTS node_packages_list_idx ON node_packages (list_id);
