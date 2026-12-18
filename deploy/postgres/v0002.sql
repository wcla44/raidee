-- Trigger function that refuses any change to an append-only table (audit log, mission outputs).
-- Attached BEFORE UPDATE OR DELETE (row level) and BEFORE TRUNCATE (statement level, since TRUNCATE
-- does not fire row triggers). Stored procedures live in their own migration file.

-- +migrate Up
-- +migrate StatementBegin
CREATE FUNCTION reject_append_only_change() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'table % is append-only: % refused', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;
-- +migrate StatementEnd

-- +migrate Down
DROP FUNCTION reject_append_only_change();
