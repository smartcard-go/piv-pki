# piv-pki

A personal and homelab **PIV Certification Authority** implementing **FIPS 201-3**, **NIST SP 800-73-5**, and **NIST SP 800-78-5** in pure Go (`CGO_ENABLED=0`).

`piv-pki` ships as two binaries:

- **`piv-pki-server`** — Headless CA server with ConnectRPC v2 API, embedded SvelteKit web UI, SQLite storage, embedded/external Temporal durable workflows, plain-HTTP CRL/AIA/OCSP/QR/Apple `.mobileconfig` distribution, ACME, EST, SCEP, and an OpenSSH CA.
- **`piv-pki`** — Client CLI for talking to physical PIV smartcards over PC/SC (enrolling cards, verifying on-card chains & Security Objects, recovering escrowed `9D` keys, signing SSH keys, installing trust roots, and authenticating via browser/OIDC).

## Features

- **Full PIV & PIV-I Hierarchy**: Root CA (online or offline air-gapped with CSR export & `ImportIssuingCert`), Issuing CA(s), dedicated Content Signer, and delegated OCSP Responder.
- **Post-Quantum Ready (Go 1.27.5)**:
  - TLS 1.3 with `X25519MLKEM768` preferred and `godebug tlskex=no256ecc` in `go.mod`.
  - ECC P-384 default authorities plus **ML-DSA-44 / ML-DSA-65 / ML-DSA-87** CA and ACME leaf certificates.
  - OpenSSH CA supporting P-384 and OpenSSH 10.6+ post-quantum composite `ssh-mldsa44-ed25519` keys.
- **PIV Card Enrollment & Objects**: Generates keys on-card (`9A`, `9C`, `9D`, `9E`), optional server-side `9D` key escrow & recovery, per-card AES-256 management key escrow, and CMS-signed **CHUID** (FASC-N + GUID), **CCC**, **Discovery**, **Printed Information**, **Facial Image** (JPEG 2000 CBEFF), **Fingerprints** (CBEFF), **CVC**, and **Security Object**.
- **Enrollment & Distribution Protocols**:
  - **Public HTTP (`--public-listen :8080`)**: `/<ca>.crl`, `/<ca>-delta.crl`, `/<ca>.p7c`, `/<ca>-issued.p7c`, `/<ca>.cer`, `/<ca>.pem`, `/<ca>.mobileconfig` (Apple macOS/iOS profile), `/qr/<path>` (scannable PNG QR codes), `/ocsp` (RFC 6960), `/ssh/revoked_keys`, and optional `/scep`.
  - **ACME (`--acme`)**: RFC 8555 ACME server with EAB credentials and domain allowlists.
  - **EST (`--est`)**: RFC 7030 `/.well-known/est/` (`cacerts`, `simpleenroll`, `simplereenroll`).
  - **SCEP (`--scep`)**: RFC 8894 `/scep` powered by `smallstep/scep`.
  - **Templates, PKCS#12 & Linting**: `tls-server`, `tls-client`, `smime`, `code-signing`, `vpn-client`, `k8s-node` templates; modern AES-256-CBC/SHA-256 `.p12` export (`go-pkcs12`); and RFC 5280 certificate linting (`zlint/v3`).
- **Authentication & Access Control**:
  - Admin password (Argon2id), **Passkeys (WebAuthn/FIDO2)**, **OpenID Connect (OIDC)** with PKCE S256 + group/email role mapping + Cardholder Self-Service Portal, and mTLS.
  - **CLI Login**: `piv-pki login` (opens browser via `pkg/browser`, stores revocable API token in OS keyring with `0600` fallback) and `piv-pki login --oidc` (native OIDC PKCE + `refresh_token` auto-refresh + server-side JWKS JWT bearer verification).
  - **Tailscale `tsnet` + `tsidp`**: Mutually exclusive `--admin-listen` (local interface) vs `--admin-tailscale` (automatic Tailscale HTTPS only, zero host admin port) with `.ts.net` OIDC routing for `tailscale/tsidp`.
- **Key Protection & Security**:
  - CA keys encrypted at rest with PBES2 (PBKDF2-HMAC-SHA-256 + AES-256-CBC); unlocked passphrase sealed in a `memguard` encrypted memory enclave.
  - **TPM 2.0**: Pure-Go `piv-pki-server tpm seal` for unattended boot unlock (`--tpm-passphrase-blob`) and standard `TSS2 PRIVATE KEY` PEM hardware-backed ECDSA signing (`go-tpm-keyfiles`).
  - Tamper-evident **SHA-256 hash-chained Audit Log** with one-click integrity verification in the Web UI and daily automated verification on Temporal.
  - Strict hash-based CSP (no `'unsafe-inline'` in `script-src`), Go stdlib CSRF protection, `--trusted-proxies`, per-IP rate limiting on both admin & public servers, OCSP caching, `--public-minimal` RFC 5280 mode, and post-quantum `age` backups.
- **Durable Operations & Observability**:
  - **Temporal Workflows** (embedded SQLite or external cluster) with reboot-durable schedules (`piv-pki-maintain`, `piv-pki-backup`, `piv-pki-alerts`, `piv-pki-audit-verify`) and retryable `NotifyWorkflow`.
  - **Notifications**: Composable `Notifier` supporting **Slack** (Incoming Webhooks & Bot API via `slack-go/slack`), **SMTP Email** (`wneessen/go-mail`, including per-cardholder expiry reminders), and **HMAC-SHA256 signed JSON webhooks** (`ntfy`/Discord/custom). Test anytime with `piv-pki notify test` or Settings UI.
  - **OpenTelemetry OTLP**: Traces and metrics (`--otel-endpoint`).

## Quick Start

### Docker Compose (with `tailscale/tsidp`)

See [contrib/compose.yaml](contrib/compose.yaml) for a ready-to-run stack pairing `ghcr.io/smartcard-go/piv-pki:latest` (over `tsnet`) with `tailscale/tsidp`.

### Running `piv-pki-server` directly

```bash
# Local admin interface mode:
piv-pki-server \
  --db /var/lib/piv-pki/piv-pki.db \
  --admin-listen 127.0.0.1:8443 \
  --public-listen 127.0.0.1:8080 \
  --public-minimal \
  --backup-dir /var/lib/piv-pki/backups \
  --acme --est

# Or exclusively on Tailscale (zero local admin port opened):
piv-pki-server \
  --db /var/lib/piv-pki/piv-pki.db \
  --admin-tailscale pki \
  --public-listen 127.0.0.1:8080 \
  --public-minimal \
  --trusted-proxies 127.0.0.1/32
```

### Authenticating and enrolling a PIV card

```bash
# Authenticate CLI (browser password / Passkey / OIDC -> OS keyring)
piv-pki --server https://piv-pki.<your-tailnet>.ts.net login

# Or native OIDC with access + refresh tokens
piv-pki --server https://piv-pki.<your-tailnet>.ts.net login --oidc

# Initialize a PIV-I CA
piv-pki init --profile piv-i --organization "Home PKI" --base-url http://pki.home.arpa:8080

# Enroll a physical PIV card with an enrollment token from the Web UI
piv-pki enroll --token <enrollment-token>

# Verify the enrolled card's certs, CHUID signature, Security Object, and revocation status
piv-pki verify
```

### Sealing the CA passphrase to a TPM 2.0

```bash
piv-pki-server tpm seal --out /etc/piv-pki/passphrase.tpm
piv-pki-server --db /var/lib/piv-pki/piv-pki.db --tpm-passphrase-blob /etc/piv-pki/passphrase.tpm
```

## Development

```bash
make codegen   # Regenerate sqlc + ConnectRPC Go & TypeScript bindings
make web       # Build embedded SvelteKit SPA (npm --prefix web ci && build)
make build     # Build CGO_ENABLED=0 piv-pki and piv-pki-server binaries
go test -race ./...
```

## License

MIT — see [LICENSE](LICENSE).
