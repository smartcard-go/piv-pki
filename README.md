# piv-pki

A personal/homelab **PIV Certification Authority (CA)** implementing NIST SP 800-73-5 and FIPS 201-3 (both `piv` and `piv-i` profiles).

Pure Go (`CGO_ENABLED=0`), backed by embedded SQLite (`modernc.org/sqlite`), `sqlc`, `goose` auto-migrations, ConnectRPC v2, and an embedded SvelteKit 2 / Svelte 5 web UI.

## Architecture

Two binaries keep smart-card hardware access on your workstation while the CA runs headless in a VM or container:

| Binary | Role | PC/SC needed? |
| --- | --- | --- |
| `piv-pki-server` | CA daemon: ConnectRPC v2 API + embedded web UI (`--listen`), plain-HTTP CRL/delta-CRL/AIA/OCSP endpoint (`--public-listen`), and background maintenance scheduler | No |
| `piv-pki` | Client CLI: talks to local smart-card readers via PC/SC and `piv-pki-server` over ConnectRPC (also retains offline/local directory mode and air-gapped `root` helpers) | Yes |

## Features

- **Hierarchy:** Online Root + Issuing + Content Signing + delegated OCSP responder, or offline air-gapped Root CA (`piv-pki root init` / `piv-pki root sign-csr`).
- **Encryption at rest & memory hardening:** CA and escrowed private keys encrypted with PBES2 PKCS#8 (PBKDF2-HMAC-SHA-256 + AES-256-CBC); unlocked CA passphrase sealed in a `memguard` encrypted memory enclave.
- **Full PIV enrollment:** `9A`, `9C`, `9D`, `9E` slots, signed `CHUID`, `CCC`, `Discovery`, `PrintedInformation`, `FacialImage` (JPEG 2000 CBEFF-signed), optional `Fingerprints` (INCITS 378 CBEFF-signed), optional Secure Messaging CVC (SP 800-73-5), and signed `SecurityObject` (`EF.SO`).
- **9D key escrow & recovery:** Optional server-side generation and PBES2-wrapped escrow of `9D` key-management keys with audited `piv-pki recover`.
- **Revocation:** Full and delta CRLs (`/<ca>.crl`, `/<ca>-delta.crl`), auto-rotating delegated OCSP responder (`/ocsp`, GET & POST), AIA/SIA `.p7c` bundles.
- **General-purpose CSR signing:** Issue `tls-server`, `tls-client`, and `smime` certificates from the Issuing CA.
- **ConnectRPC v2 & security:** `protovalidate` request validation, `grpchealth/v2`, opt-in `grpcreflect/v2` (`--reflect`), `otelconnect` telemetry, per-IP rate limiting on auth/enrollment (`golang.org/x/time/rate`), Argon2id admin passwords (with legacy scrypt verification), `HttpOnly` session cookies, Bearer API tokens (`pivpki_...`), optional PIV `9A` mTLS, Go stdlib `http.CrossOriginProtection` CSRF guard, opt-in CORS (`--cors-origins` via `connectrpc.com/cors`), cleartext HTTP/2 (`h2c`), and YAML/TOML/JSON config file support via `clikit/config`.
- **Durable workflows (Temporal):** Supports both an **embedded** in-process SQLite Temporal server (`--temporal-mode=embedded`, default, `CGO_ENABLED=0`) and an **external** Temporal cluster (`--temporal-mode=external --temporal-address=...` with optional mTLS), plus `--temporal-mode=off` to fall back to the lightweight in-process ticker. Runs periodic maintenance (`piv-pki-maintain`), CRL regeneration, and OCSP rotation with exponential-backoff retries.
- **Audit log:** Append-only SQLite log of CA initialization, issuance, enrollment, recovery, and revocation.

## Quick start

### 1. Start the server

```bash
piv-pki-server \
  --db ./piv-pki.db \
  --listen :8443 \
  --public-listen :8080
```

For unattended restarts, provide `PIV_PKI_PASSPHRASE` or `--passphrase-file /path/to/passphrase`.
For TLS, pass `--tls-cert` and `--tls-key` (or run behind a reverse proxy).

Open `http://localhost:8443` (or your TLS URL), set the initial admin password, and run the **Initialize PKI** wizard.

### 2. Enroll a PIV card

1. In the web UI, create a **Cardholder** (optionally upload a portrait photo).
2. Under **PIV Cards**, allocate a card and open its detail page.
3. Click **Create One-Time Token** to generate a short-lived ticket command:

```bash
piv-pki enroll --server https://pki.example.com --token enroll_...
```

The CLI generates keys on the card, sends only the public keys (SPKI) to `piv-pki-server`, writes the signed certificates and PIV data objects, reads them back to obtain a signed `SecurityObject` (`EF.SO`), and marks the card active.

### 3. Offline Root CA (optional)

```bash
# On an air-gapped machine:
piv-pki root init --org "Homelab" --out-cert root.pem --out-key root.key.pem

# Paste root.pem into the Initialize PKI wizard to receive issuing.csr.pem, then sign it:
piv-pki root sign-csr --root-cert root.pem --root-key root.key.pem --csr issuing.csr.pem --out issuing.pem
```

## Public PKI endpoints (`--public-listen`)

Relying parties fetch revocation and AIA data over plain HTTP (as required by RFC 5280):

- `GET /<ca>.crl` — latest full DER CRL
- `GET /<ca>-delta.crl` — latest delta DER CRL
- `GET /<ca>.p7c` — AIA PKCS#7 certs-only bundle
- `GET /<ca>-issued.p7c` — SIA PKCS#7 certs-only bundle
- `GET /<ca>.cer` / `GET /<ca>.pem` — CA certificate
- `GET|POST /ocsp` — RFC 6960 OCSP responder

## Building from source

Pre-built static web assets live in `web/build` so `go build` / `go install` work without Node.js:

```bash
make build
```

To regenerate `sqlc` / `buf` bindings or rebuild the SvelteKit UI after edits:

```bash
make generate
make web
```

## License

MIT — see [LICENSE](LICENSE).
