-- +goose Up
ALTER TABLE enrollment_tokens ADD COLUMN issued_at TEXT;

-- +goose Down
ALTER TABLE enrollment_tokens DROP COLUMN issued_at;
