-- +goose Up
ALTER TABLE sessions ADD COLUMN role TEXT NOT NULL DEFAULT 'admin';

CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    subject TEXT NOT NULL,
    credential_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);

-- +goose Down
DROP TABLE IF EXISTS webauthn_credentials;
