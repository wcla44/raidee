-- Shared trigger function: keeps updated_at current on every mutable table.
-- Stored procedures live in their own migration file.

-- +migrate Up
-- +migrate StatementBegin
CREATE FUNCTION set_updated_at() RETURNS trigger AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +migrate StatementEnd

-- +migrate Down
DROP FUNCTION set_updated_at();
