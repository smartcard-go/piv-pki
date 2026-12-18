-- +goose Up
ALTER TABLE enrollment_tokens ADD COLUMN require_attestation INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE enrollment_tokens DROP COLUMN require_attestation;
