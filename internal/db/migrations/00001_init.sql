-- +goose Up
PRAGMA foreign_keys = ON;

CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE authorities (
    name TEXT PRIMARY KEY,
    role TEXT NOT NULL,               -- root, issuing, content-signing, ocsp-responder, cvc-ca
    issuer TEXT NOT NULL,             -- issuing authority name (self for root)
    algorithm TEXT NOT NULL,
    is_offline INTEGER NOT NULL DEFAULT 0,
    cert_pem TEXT NOT NULL,
    key_pem TEXT NOT NULL DEFAULT '', -- RFC 5958 PBES2 encrypted private key PEM (empty if offline/HSM)
    serial TEXT NOT NULL,
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    crl_number INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT,
    revocation_reason INTEGER,
    created_at TEXT NOT NULL
);

CREATE TABLE cardholders (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    upn TEXT NOT NULL DEFAULT '',
    cardholder_uuid TEXT NOT NULL UNIQUE,
    employee_affiliation TEXT NOT NULL DEFAULT 'Employee',
    org_affiliation_1 TEXT NOT NULL DEFAULT '',
    org_affiliation_2 TEXT NOT NULL DEFAULT '',
    agency_serial TEXT NOT NULL DEFAULT '',
    facial_image BLOB,
    facial_mime TEXT NOT NULL DEFAULT '',
    fingerprints BLOB,
    iris_images BLOB,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE cards (
    card_uuid TEXT PRIMARY KEY,
    cardholder_id TEXT NOT NULL REFERENCES cardholders(id) ON DELETE CASCADE,
    fascn_hex TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending', -- pending, active, revoked, retired
    issued_at TEXT,
    expires_at TEXT NOT NULL,
    max_object_size INTEGER NOT NULL DEFAULT 0,
    chuid_der BLOB,
    cvc_der BLOB,
    security_object_der BLOB,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX idx_cards_cardholder ON cards(cardholder_id);

CREATE TABLE certificates (
    serial TEXT PRIMARY KEY,          -- uppercase hex
    issuer TEXT NOT NULL,
    kind TEXT NOT NULL,               -- root, issuing, content-signing, ocsp-responder, 9a, 9c, 9d, 9e, 82..95, tls-server, tls-client, smime
    subject TEXT NOT NULL,
    card_uuid TEXT NOT NULL DEFAULT '',
    cardholder_id TEXT NOT NULL DEFAULT '',
    sha256_fingerprint TEXT NOT NULL, -- uppercase hex
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    revoked_at TEXT,
    revocation_reason INTEGER,
    cert_pem TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_certs_card_uuid ON certificates(card_uuid);
CREATE INDEX idx_certs_issuer ON certificates(issuer);
CREATE INDEX idx_certs_fingerprint ON certificates(sha256_fingerprint);

CREATE TABLE escrowed_keys (
    id TEXT PRIMARY KEY,
    card_uuid TEXT NOT NULL REFERENCES cards(card_uuid) ON DELETE CASCADE,
    cardholder_id TEXT NOT NULL REFERENCES cardholders(id) ON DELETE CASCADE,
    slot TEXT NOT NULL,               -- 9d, 82..95
    cert_serial TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    wrapped_key_pem TEXT NOT NULL,    -- PBES2-encrypted PKCS#8 (or CMS AuthEnvelopedData)
    created_at TEXT NOT NULL,
    recovered_at TEXT
);

CREATE INDEX idx_escrow_cardholder ON escrowed_keys(cardholder_id);
CREATE INDEX idx_escrow_card ON escrowed_keys(card_uuid);

CREATE TABLE enrollment_tokens (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,  -- SHA-256 hex of opaque token
    card_uuid TEXT NOT NULL REFERENCES cards(card_uuid) ON DELETE CASCADE,
    slots_csv TEXT NOT NULL,          -- e.g. "9a,9c,9d,9e"
    escrow_9d INTEGER NOT NULL DEFAULT 0,
    issue_cvc INTEGER NOT NULL DEFAULT 0,
    include_facial INTEGER NOT NULL DEFAULT 1,
    include_fingerprints INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE crls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    issuer TEXT NOT NULL,
    crl_number INTEGER NOT NULL,
    is_delta INTEGER NOT NULL DEFAULT 0,
    base_crl_number INTEGER,
    der BLOB NOT NULL,
    this_update TEXT NOT NULL,
    next_update TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_crls_issuer ON crls(issuer, is_delta, crl_number DESC);

CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    subject TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE api_tokens (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    prefix TEXT NOT NULL,
    last_used_at TEXT,
    expires_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX idx_audit_created ON audit_logs(created_at DESC);

-- +goose Down
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS api_tokens;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS crls;
DROP TABLE IF EXISTS enrollment_tokens;
DROP TABLE IF EXISTS escrowed_keys;
DROP TABLE IF EXISTS certificates;
DROP TABLE IF EXISTS cards;
DROP TABLE IF EXISTS cardholders;
DROP TABLE IF EXISTS authorities;
DROP TABLE IF EXISTS settings;
