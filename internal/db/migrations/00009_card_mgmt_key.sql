-- +goose Up
ALTER TABLE cards ADD COLUMN mgmt_key_enc BLOB;

-- +goose Down
ALTER TABLE cards DROP COLUMN mgmt_key_enc;
