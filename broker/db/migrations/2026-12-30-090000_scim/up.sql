-- People and groups as the identity provider sends them (broker/src/scim.rs).
CREATE TABLE IF NOT EXISTS scim_users (
    id TEXT PRIMARY KEY,
    user_name TEXT NOT NULL,
    -- In lower case, by the Broker: what the database makes of other than
    -- plain letters depends on its locale.
    name_key TEXT NOT NULL UNIQUE,
    external_id TEXT,
    display_name TEXT,
    -- [{"value": …, "type": …}]
    emails JSONB NOT NULL DEFAULT '[]',
    active BOOLEAN NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT timezone('UTC', NOW()),
    changed_at TIMESTAMP NOT NULL DEFAULT timezone('UTC', NOW())
);
CREATE TABLE IF NOT EXISTS scim_groups (
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL UNIQUE,
    external_id TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT timezone('UTC', NOW()),
    changed_at TIMESTAMP NOT NULL DEFAULT timezone('UTC', NOW())
);
CREATE TABLE IF NOT EXISTS scim_members (
    group_id TEXT NOT NULL REFERENCES scim_groups (id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES scim_users (id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_scim_members_user ON scim_members (user_id);
-- Names that belonged to somebody and no longer do. Such a person may still
-- have a session, or even sign in, which must not be worth more than before they
-- were removed. So this has no end, but for somebody having the name again.
CREATE TABLE IF NOT EXISTS scim_former (
    name TEXT PRIMARY KEY,
    since TIMESTAMP NOT NULL DEFAULT timezone('UTC', NOW())
);
-- One row. Every change counts it up, one at a time.
CREATE TABLE IF NOT EXISTS scim_state (
    one BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (one),
    version BIGINT NOT NULL DEFAULT 0,
    changed_at TIMESTAMP
);
INSERT INTO scim_state DEFAULT VALUES ON CONFLICT DO NOTHING;
