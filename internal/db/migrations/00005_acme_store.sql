-- +goose Up
CREATE TABLE acme_store_kv (
    kind TEXT NOT NULL,
    id   TEXT NOT NULL,
    seq  INTEGER NOT NULL DEFAULT 0,
    data BLOB NOT NULL,
    PRIMARY KEY (kind, id)
);
CREATE INDEX idx_acme_store_kv_kind_seq ON acme_store_kv(kind, seq);

-- +goose Down
DROP TABLE IF EXISTS acme_store_kv;
