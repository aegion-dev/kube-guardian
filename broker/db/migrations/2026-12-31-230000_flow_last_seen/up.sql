-- When a flow was last seen. `time_stamp` is when it was seen first: a row is
-- written once and a repeat adds none. NULL: from before this column, so only the
-- first time is known.
ALTER TABLE pod_traffic ADD COLUMN last_seen TIMESTAMP;

-- It is written again about once an hour for a flow that goes on. With room on
-- the page that touches no index.
ALTER TABLE pod_traffic SET (fillfactor = 90);
