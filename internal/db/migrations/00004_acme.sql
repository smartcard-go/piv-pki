-- +goose Up
CREATE TABLE IF NOT EXISTS acme_eab_keys (
    kid TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    hmac_key_b64 TEXT NOT NULL,
    used_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS acme_accounts (
    id TEXT PRIMARY KEY,
    jwk_thumbprint TEXT NOT NULL UNIQUE,
    jwk_json TEXT NOT NULL,
    contact_json TEXT NOT NULL DEFAULT '[]',
    eab_kid TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'valid',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS acme_orders (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    status TEXT NOT NULL,
    identifiers_json TEXT NOT NULL,
    authz_ids_json TEXT NOT NULL,
    cert_serial TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS acme_authorizations (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    order_id TEXT NOT NULL,
    identifier_type TEXT NOT NULL,
    identifier_value TEXT NOT NULL,
    status TEXT NOT NULL,
    challenges_json TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- +goose Down
DROP TABLE IF EXISTS acme_authorizations;
DROP TABLE IF EXISTS acme_orders;
DROP TABLE IF EXISTS acme_accounts;
DROP TABLE IF EXISTS acme_eab_keys;
