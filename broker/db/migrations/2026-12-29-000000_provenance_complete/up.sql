-- Whether every place an image's provenance can be was read, so that none in
-- `attestations` means there is none. False for results stored before.
ALTER TABLE image_attestations
    ADD COLUMN IF NOT EXISTS provenance_complete BOOLEAN NOT NULL DEFAULT FALSE;
