-- +goose Up
CREATE TABLE ssh_authorities (
    name       TEXT PRIMARY KEY,
    role       TEXT NOT NULL,
    algorithm  TEXT NOT NULL,
    public_key TEXT NOT NULL,
    key_pem    TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE ssh_certificates (
    serial          INTEGER PRIMARY KEY AUTOINCREMENT,
    ca_name         TEXT NOT NULL,
    cert_type       TEXT NOT NULL,
    key_id          TEXT NOT NULL,
    principals_csv  TEXT NOT NULL,
    public_key_fp   TEXT NOT NULL,
    valid_after     TEXT NOT NULL,
    valid_before    TEXT NOT NULL,
    revoked_at      TEXT,
    cert_authorized TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE INDEX idx_ssh_certificates_ca_name ON ssh_certificates(ca_name);
CREATE INDEX idx_ssh_certificates_revoked ON ssh_certificates(revoked_at);

-- +goose Down
DROP TABLE IF EXISTS ssh_certificates;
DROP TABLE IF EXISTS ssh_authorities;
