-- When someone began to create a ticket for it, so that two people (or two
-- clicks) do not create two (broker/src/jira.rs).
ALTER TABLE follow_ups ADD COLUMN IF NOT EXISTS ticket_claimed_at TIMESTAMP NULL;
