-- Keys for reading the API from outside (broker/src/api_keys.rs). The key
-- itself is shown once and never stored: only its SHA-256.
CREATE TABLE api_keys (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR NOT NULL,
    hash VARCHAR NOT NULL UNIQUE,
    -- How the key begins, to tell which one somebody has.
    hint VARCHAR NOT NULL,
    -- NULL: all of them.
    namespaces TEXT[],
    created_by VARCHAR NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT timezone('UTC', NOW()),
    expires_at TIMESTAMP NOT NULL,
    last_used_at TIMESTAMP,
    revoked_at TIMESTAMP,
    revoked_by VARCHAR
);
-- The access log names a key by this, so no other may have had it.
CREATE UNIQUE INDEX api_keys_name ON api_keys (LOWER(name));
