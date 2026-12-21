-- Settings
-- name: GetSetting :one
SELECT value FROM settings WHERE key = ?;

-- name: SetSetting :exec
INSERT INTO settings (key, value, updated_at)
VALUES (?, ?, ?)
ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at;

-- name: SetSettingIfAbsent :execrows
INSERT OR IGNORE INTO settings (key, value, updated_at)
VALUES (?, ?, ?);

-- Authorities
-- name: InsertAuthority :exec
INSERT INTO authorities (name, role, issuer, algorithm, is_offline, cert_pem, key_pem, serial, not_before, not_after, crl_number, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetAuthority :one
SELECT * FROM authorities WHERE name = ?;

-- name: ListAuthorities :many
SELECT * FROM authorities ORDER BY created_at ASC;

-- name: UpdateAuthorityCRLNumber :exec
UPDATE authorities SET crl_number = ? WHERE name = ?;

-- name: UpdateAuthorityCert :exec
UPDATE authorities SET cert_pem = ?, serial = ?, not_before = ?, not_after = ? WHERE name = ?;

-- name: RevokeAuthority :exec
UPDATE authorities SET revoked_at = ?, revocation_reason = ? WHERE name = ? AND revoked_at IS NULL;

-- Cardholders
-- name: InsertCardholder :exec
INSERT INTO cardholders (id, name, email, upn, cardholder_uuid, employee_affiliation, org_affiliation_1, org_affiliation_2, agency_serial, facial_image, facial_mime, fingerprints, iris_images, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetCardholder :one
SELECT * FROM cardholders WHERE id = ?;

-- name: GetCardholderByEmail :one
SELECT * FROM cardholders WHERE LOWER(email) = LOWER(?) LIMIT 1;

-- name: ListCardholders :many
SELECT * FROM cardholders ORDER BY name ASC;

-- name: UpdateCardholder :exec
UPDATE cardholders
SET name = ?, email = ?, upn = ?, employee_affiliation = ?, org_affiliation_1 = ?, org_affiliation_2 = ?, agency_serial = ?, updated_at = ?
WHERE id = ?;

-- name: UpdateCardholderFacial :exec
UPDATE cardholders SET facial_image = ?, facial_mime = ?, updated_at = ? WHERE id = ?;

-- name: DeleteCardholder :exec
DELETE FROM cardholders WHERE id = ?;

-- Cards
-- name: InsertCard :exec
INSERT INTO cards (card_uuid, cardholder_id, fascn_hex, label, status, expires_at, max_object_size, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetCard :one
SELECT * FROM cards WHERE card_uuid = ?;

-- name: ListCards :many
SELECT * FROM cards ORDER BY created_at DESC;

-- name: ListCardsByCardholder :many
SELECT * FROM cards WHERE cardholder_id = ? ORDER BY created_at DESC;

-- name: UpdateCardActivated :exec
UPDATE cards
SET status = 'active', issued_at = ?, chuid_der = ?, cvc_der = ?, security_object_der = ?, updated_at = ?
WHERE card_uuid = ?;

-- name: UpdateCardStatus :exec
UPDATE cards SET status = ?, updated_at = ? WHERE card_uuid = ?;

-- name: UpdateCardMgmtKey :exec
UPDATE cards SET mgmt_key_enc = ?, updated_at = ? WHERE card_uuid = ?;

-- name: DeleteCard :exec
DELETE FROM cards WHERE card_uuid = ?;

-- Certificates
-- name: InsertCertificate :exec
INSERT INTO certificates (serial, issuer, kind, subject, card_uuid, cardholder_id, sha256_fingerprint, not_before, not_after, cert_pem, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetCertificate :one
SELECT * FROM certificates WHERE serial = ?;

-- name: GetCertificateByFingerprint :one
SELECT * FROM certificates WHERE sha256_fingerprint = ?;

-- name: ListCertificates :many
SELECT * FROM certificates ORDER BY created_at DESC;

-- name: ListCertificatesByCard :many
SELECT * FROM certificates WHERE card_uuid = ? ORDER BY kind ASC;

-- name: ListCertificatesByCardholder :many
SELECT * FROM certificates WHERE cardholder_id = ? ORDER BY created_at DESC;

-- name: ListRevokedByIssuer :many
SELECT * FROM certificates WHERE issuer = ? AND revoked_at IS NOT NULL ORDER BY revoked_at ASC;

-- name: RevokeCertificate :exec
UPDATE certificates SET revoked_at = ?, revocation_reason = ? WHERE serial = ? AND revoked_at IS NULL;

-- name: RevokeCertificatesByCard :exec
UPDATE certificates SET revoked_at = ?, revocation_reason = ? WHERE card_uuid = ? AND revoked_at IS NULL;

-- name: CountStats :one
SELECT
    (SELECT COUNT(*) FROM authorities) AS authorities_count,
    (SELECT COUNT(*) FROM cardholders) AS cardholders_count,
    (SELECT COUNT(*) FROM cards) AS cards_count,
    (SELECT COUNT(*) FROM cards WHERE status = 'active') AS active_cards_count,
    (SELECT COUNT(*) FROM certificates) AS certificates_count,
    (SELECT COUNT(*) FROM certificates WHERE revoked_at IS NOT NULL) AS revoked_count,
    (SELECT COUNT(*) FROM certificates c WHERE c.revoked_at IS NULL AND c.not_after <= sqlc.arg(expiring_before)) AS expiring_soon_count,
    (SELECT COUNT(*) FROM escrowed_keys) AS escrowed_keys_count;

-- Escrowed Keys
-- name: InsertEscrowedKey :exec
INSERT INTO escrowed_keys (id, card_uuid, cardholder_id, slot, cert_serial, algorithm, wrapped_key_pem, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetEscrowedKey :one
SELECT * FROM escrowed_keys WHERE id = ?;

-- name: ListEscrowedKeys :many
SELECT * FROM escrowed_keys ORDER BY created_at DESC;

-- name: ListEscrowedKeysByCardholder :many
SELECT * FROM escrowed_keys WHERE cardholder_id = ? ORDER BY created_at DESC;

-- name: MarkEscrowedKeyRecovered :exec
UPDATE escrowed_keys SET recovered_at = ? WHERE id = ?;

-- Enrollment Tokens
-- name: InsertEnrollmentToken :exec
INSERT INTO enrollment_tokens (id, token_hash, card_uuid, slots_csv, escrow_9d, issue_cvc, include_facial, include_fingerprints, require_attestation, expires_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetEnrollmentTokenByHash :one
SELECT * FROM enrollment_tokens WHERE token_hash = ?;

-- name: ListEnrollmentTokens :many
SELECT * FROM enrollment_tokens ORDER BY created_at DESC;

-- name: MarkEnrollmentTokenIssued :execrows
UPDATE enrollment_tokens SET issued_at = ? WHERE id = ? AND issued_at IS NULL AND used_at IS NULL AND revoked_at IS NULL;

-- name: MarkEnrollmentTokenUsed :exec
UPDATE enrollment_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL;

-- name: RevokeEnrollmentToken :exec
UPDATE enrollment_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL;

-- CRLs
-- name: InsertCRL :exec
INSERT INTO crls (issuer, crl_number, is_delta, base_crl_number, der, this_update, next_update, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetLatestCRL :one
SELECT * FROM crls WHERE issuer = ? AND is_delta = ? ORDER BY crl_number DESC LIMIT 1;

-- name: ListLatestCRLs :many
SELECT c.* FROM crls c
INNER JOIN (
    SELECT issuer, is_delta, MAX(crl_number) AS max_num
    FROM crls GROUP BY issuer, is_delta
) m ON c.issuer = m.issuer AND c.is_delta = m.is_delta AND c.crl_number = m.max_num
ORDER BY c.issuer ASC, c.is_delta ASC;

-- Sessions
-- name: InsertSession :exec
INSERT INTO sessions (token_hash, subject, role, expires_at, created_at)
VALUES (?, ?, ?, ?, ?);

-- name: GetSession :one
SELECT * FROM sessions WHERE token_hash = ?;

-- name: DeleteSession :exec
DELETE FROM sessions WHERE token_hash = ?;

-- name: DeleteExpiredSessions :exec
DELETE FROM sessions WHERE expires_at <= ?;

-- API Tokens
-- name: InsertAPIToken :exec
INSERT INTO api_tokens (id, name, token_hash, prefix, expires_at, created_at)
VALUES (?, ?, ?, ?, ?, ?);

-- name: GetAPITokenByHash :one
SELECT * FROM api_tokens WHERE token_hash = ? AND revoked_at IS NULL;

-- name: ListAPITokens :many
SELECT * FROM api_tokens ORDER BY created_at DESC;

-- name: TouchAPIToken :exec
UPDATE api_tokens SET last_used_at = ? WHERE id = ?;

-- name: RevokeAPIToken :exec
UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL;

-- Audit Logs
-- name: InsertAuditLog :exec
INSERT INTO audit_logs (actor, action, target_type, target_id, detail, created_at, prev_hash, entry_hash)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetLastAuditHash :one
SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1;

-- name: ListAuditLogs :many
SELECT * FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?;

-- name: ListAuditLogsAsc :many
SELECT * FROM audit_logs ORDER BY id ASC;

-- ACME EAB Keys
-- name: InsertACMEEABKey :exec
INSERT INTO acme_eab_keys (kid, name, hmac_key_b64, created_at)
VALUES (?, ?, ?, ?);

-- name: GetACMEEABKey :one
SELECT * FROM acme_eab_keys WHERE kid = ?;

-- name: ListACMEEABKeys :many
SELECT * FROM acme_eab_keys ORDER BY created_at DESC;

-- name: MarkACMEEABKeyUsed :execrows
UPDATE acme_eab_keys SET used_at = ? WHERE kid = ? AND used_at IS NULL AND revoked_at IS NULL;

-- name: RevokeACMEEABKey :exec
UPDATE acme_eab_keys SET revoked_at = ? WHERE kid = ? AND revoked_at IS NULL;

-- ACME Accounts
-- name: InsertACMEAccount :exec
INSERT INTO acme_accounts (id, jwk_thumbprint, jwk_json, contact_json, eab_kid, status, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: GetACMEAccount :one
SELECT * FROM acme_accounts WHERE id = ?;

-- name: GetACMEAccountByThumbprint :one
SELECT * FROM acme_accounts WHERE jwk_thumbprint = ?;

-- name: UpdateACMEAccountStatus :exec
UPDATE acme_accounts SET status = ? WHERE id = ?;

-- ACME Orders
-- name: InsertACMEOrder :exec
INSERT INTO acme_orders (id, account_id, status, identifiers_json, authz_ids_json, cert_serial, expires_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetACMEOrder :one
SELECT * FROM acme_orders WHERE id = ?;

-- name: UpdateACMEOrderStatus :exec
UPDATE acme_orders SET status = ?, cert_serial = ? WHERE id = ?;

-- ACME Authorizations
-- name: InsertACMEAuthorization :exec
INSERT INTO acme_authorizations (id, account_id, order_id, identifier_type, identifier_value, status, challenges_json, expires_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetACMEAuthorization :one
SELECT * FROM acme_authorizations WHERE id = ?;

-- name: UpdateACMEAuthorization :exec
UPDATE acme_authorizations SET status = ?, challenges_json = ? WHERE id = ?;

-- ACME Store Visibility
-- name: ListACMEStoreByKind :many
SELECT id, data FROM acme_store_kv WHERE kind = ? ORDER BY seq DESC LIMIT 200;

-- SSH Authorities
-- name: InsertSSHAuthority :exec
INSERT INTO ssh_authorities (name, role, algorithm, public_key, key_pem, created_at)
VALUES (?, ?, ?, ?, ?, ?);

-- name: GetSSHAuthority :one
SELECT * FROM ssh_authorities WHERE name = ?;

-- name: ListSSHAuthorities :many
SELECT * FROM ssh_authorities ORDER BY name ASC;

-- SSH Certificates
-- name: InsertSSHCertificate :one
INSERT INTO ssh_certificates (ca_name, cert_type, key_id, principals_csv, public_key_fp, valid_after, valid_before, cert_authorized, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: GetSSHCertificate :one
SELECT * FROM ssh_certificates WHERE serial = ?;

-- name: ListSSHCertificates :many
SELECT * FROM ssh_certificates ORDER BY serial DESC LIMIT 200;

-- name: ListRevokedSSHCertificates :many
SELECT * FROM ssh_certificates WHERE revoked_at IS NOT NULL ORDER BY serial ASC;

-- name: RevokeSSHCertificate :exec
UPDATE ssh_certificates SET revoked_at = ? WHERE serial = ? AND revoked_at IS NULL;

-- WebAuthn Credentials
-- name: InsertWebAuthnCredential :exec
INSERT INTO webauthn_credentials (id, name, subject, credential_json, created_at)
VALUES (?, ?, ?, ?, ?);

-- name: GetWebAuthnCredential :one
SELECT * FROM webauthn_credentials WHERE id = ?;

-- name: ListWebAuthnCredentials :many
SELECT * FROM webauthn_credentials ORDER BY created_at DESC;

-- name: UpdateWebAuthnCredential :exec
UPDATE webauthn_credentials SET credential_json = ?, last_used_at = ? WHERE id = ?;

-- name: DeleteWebAuthnCredential :exec
DELETE FROM webauthn_credentials WHERE id = ?;

-- name: CountWebAuthnCredentials :one
SELECT COUNT(*) FROM webauthn_credentials;


