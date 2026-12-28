-- Files of the image that hold a key, token or password, from the node's
-- scan (src/image_secrets.rs):
--   { "found": [{ "path": "/app/.env", "what": "private key" }], "more": 0, "complete": true }
-- Never a value. NULL: the image was not searched, which reads as unknown.
ALTER TABLE node_catalog_claims ADD COLUMN IF NOT EXISTS secrets JSONB;
