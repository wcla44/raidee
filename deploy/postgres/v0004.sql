-- Data migration: the 'default' group, where a raidlet lands when nothing else was decided. The
-- server refuses to start without it. Kept apart from the DDL (schema files are DDL only).

-- +migrate Up
INSERT INTO groups (name, description, created_by) VALUES ('default', 'Default pool', 'system');

-- +migrate Down
DELETE FROM groups WHERE name = 'default';
