-- Hybrid post-quantum raidlet keys (ADR 0029): an Ed25519 + ML-DSA-87 public key is about
-- 3.5 KB once encoded ("hy1:" + base64 of 32 + 2592 bytes). The previous bound (256) only fitted
-- Ed25519 keys.

-- +migrate Up
ALTER TABLE raidlet_enrollments DROP CONSTRAINT raidlet_enrollments_pubkey_check;
ALTER TABLE raidlet_enrollments ADD CONSTRAINT raidlet_enrollments_pubkey_check CHECK (length(pubkey) <= 8192);

-- +migrate Down
ALTER TABLE raidlet_enrollments DROP CONSTRAINT raidlet_enrollments_pubkey_check;
ALTER TABLE raidlet_enrollments ADD CONSTRAINT raidlet_enrollments_pubkey_check CHECK (length(pubkey) <= 256);
