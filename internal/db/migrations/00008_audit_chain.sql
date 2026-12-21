-- +goose Up
ALTER TABLE audit_logs ADD COLUMN prev_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN entry_hash TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE audit_logs DROP COLUMN entry_hash;
ALTER TABLE audit_logs DROP COLUMN prev_hash;
