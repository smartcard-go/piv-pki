package ca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"golang.org/x/crypto/ssh"

	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
	"github.com/smartcard-go/piv-pki/internal/telemetry"
)

// SSHSignParams configures SignSSHKey.
type SSHSignParams struct {
	CertType   string   // "user" or "host"
	PublicKey  string   // OpenSSH authorized_keys format
	KeyID      string   // optional certificate key_id
	Principals []string // usernames (user cert) or hostnames (host cert)
	TTL        time.Duration
	Extensions []string // user certs only; empty = standard OpenSSH defaults
	Actor      string
}

var defaultSSHUserExtensions = map[string]string{
	"permit-X11-forwarding":   "",
	"permit-agent-forwarding": "",
	"permit-port-forwarding":  "",
	"permit-pty":              "",
	"permit-user-rc":          "",
}

// InitSSHCA creates a new SSH CA ("user" or "host") using ed25519, p384, or
// post-quantum OpenSSH 10.6+ mldsa44-ed25519, encrypted in SQLite via the
// unlocked keystore.
func (e *Engine) InitSSHCA(ctx context.Context, role, algorithm, actor string) (sqlcgen.SshAuthority, error) {
	role = strings.ToLower(strings.TrimSpace(role))
	if role != "user" && role != "host" {
		return sqlcgen.SshAuthority{}, fmt.Errorf("ca: ssh CA role must be user or host, got %q", role)
	}
	alg := strings.ToLower(strings.TrimSpace(algorithm))
	if alg == "" {
		alg = "ed25519"
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.requireUnlockedLocked(); err != nil {
		return sqlcgen.SshAuthority{}, err
	}
	if _, err := e.q.GetSSHAuthority(ctx, role); err == nil {
		return sqlcgen.SshAuthority{}, fmt.Errorf("ca: ssh %s CA already exists", role)
	}

	signer, err := generateSSHCAKey(alg)
	if err != nil {
		return sqlcgen.SshAuthority{}, err
	}
	sshSigner, err := ssh.NewSignerFromKey(signer)
	if err != nil {
		return sqlcgen.SshAuthority{}, fmt.Errorf("ca: ssh signer: %w", err)
	}
	wrapped, err := e.ks.Wrap(signer)
	if err != nil {
		return sqlcgen.SshAuthority{}, fmt.Errorf("ca: wrap ssh CA key: %w", err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshSigner.PublicKey())))
	nowStr := e.now().Format(time.RFC3339)
	if err := e.q.InsertSSHAuthority(ctx, sqlcgen.InsertSSHAuthorityParams{
		Name:      role,
		Role:      role,
		Algorithm: alg,
		PublicKey: pubLine,
		KeyPem:    string(wrapped),
		CreatedAt: nowStr,
	}); err != nil {
		return sqlcgen.SshAuthority{}, err
	}
	e.ks.PutSigner("ssh:"+role, signer)
	e.auditLocked(ctx, actor, "ssh.init_ca", "ssh_authority", role, alg)
	return e.q.GetSSHAuthority(ctx, role)
}

func generateSSHCAKey(alg string) (crypto.Signer, error) {
	switch alg {
	case "ed25519":
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	case "p384", "ecdsa-p384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "mldsa44-ed25519", ssh.KeyAlgoMLDSA44Ed25519:
		return ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	default:
		return nil, fmt.Errorf("ca: unsupported ssh CA algorithm %q (want ed25519, p384, or mldsa44-ed25519)", alg)
	}
}

// ListSSHAuthorities returns all configured SSH CAs (public metadata only).
func (e *Engine) ListSSHAuthorities(ctx context.Context) ([]sqlcgen.SshAuthority, error) {
	return e.q.ListSSHAuthorities(ctx)
}

// SignSSHKey signs an OpenSSH user or host public key with the matching SSH CA.
func (e *Engine) SignSSHKey(ctx context.Context, p *SSHSignParams) (sqlcgen.SshCertificate, error) {
	certType := strings.ToLower(strings.TrimSpace(p.CertType))
	if certType != "user" && certType != "host" {
		return sqlcgen.SshCertificate{}, fmt.Errorf("ca: ssh cert_type must be user or host, got %q", p.CertType)
	}
	pubKey, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(p.PublicKey)))
	if err != nil {
		return sqlcgen.SshCertificate{}, fmt.Errorf("ca: parse ssh public key: %w", err)
	}
	var principals []string
	for _, pr := range p.Principals {
		if pr = strings.TrimSpace(pr); pr != "" {
			principals = append(principals, pr)
		}
	}
	if len(principals) == 0 {
		return sqlcgen.SshCertificate{}, errors.New("ca: at least one SSH principal is required")
	}
	ttl := p.TTL
	if ttl <= 0 {
		if certType == "host" {
			ttl = 30 * 24 * time.Hour
		} else {
			ttl = 12 * time.Hour
		}
	}
	maxTTL := 30 * 24 * time.Hour
	if certType == "host" {
		maxTTL = 365 * 24 * time.Hour
	}
	if ttl > maxTTL {
		return sqlcgen.SshCertificate{}, fmt.Errorf("ca: ssh %s cert TTL %s exceeds maximum %s", certType, ttl, maxTTL)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.requireUnlockedLocked(); err != nil {
		return sqlcgen.SshCertificate{}, err
	}
	caSigner, err := e.sshSignerLocked(ctx, certType)
	if err != nil {
		return sqlcgen.SshCertificate{}, err
	}

	now := e.now()
	validAfter := now.Add(-1 * time.Minute)
	validBefore := now.Add(ttl)
	keyID := strings.TrimSpace(p.KeyID)
	if keyID == "" {
		keyID = strings.Join(principals, ",")
		if comment != "" {
			keyID += " (" + comment + ")"
		}
	}

	// Reserve a unique serial in SQLite first via InsertSSHCertificate? No:
	// use current unix nano + random 16 bits, or insert placeholder then sign.
	// Using a 64-bit positive monotonic timestamp/random serial ensures uniqueness.
	var serialBytes [7]byte
	_, _ = rand.Read(serialBytes[:])
	var serial uint64
	for _, b := range serialBytes {
		serial = (serial << 8) | uint64(b)
	}

	var sshType uint32 = ssh.UserCert
	if certType == "host" {
		sshType = ssh.HostCert
	}
	cert := &ssh.Certificate{
		Key:             pubKey,
		Serial:          serial,
		CertType:        sshType,
		KeyId:           keyID,
		ValidPrincipals: principals,
		ValidAfter:      uint64(max(validAfter.Unix(), 0)),
		ValidBefore:     uint64(max(validBefore.Unix(), 0)),
	}
	if certType == "user" {
		cert.Extensions = buildSSHUserExtensions(p.Extensions)
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		return sqlcgen.SshCertificate{}, fmt.Errorf("ca: sign ssh certificate: %w", err)
	}
	certLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
	fp := ssh.FingerprintSHA256(pubKey)

	row, err := e.q.InsertSSHCertificate(ctx, sqlcgen.InsertSSHCertificateParams{
		CaName:         certType,
		CertType:       certType,
		KeyID:          keyID,
		PrincipalsCsv:  strings.Join(principals, ","),
		PublicKeyFp:    fp,
		ValidAfter:     validAfter.UTC().Format(time.RFC3339),
		ValidBefore:    validBefore.UTC().Format(time.RFC3339),
		CertAuthorized: certLine,
		CreatedAt:      now.Format(time.RFC3339),
	})
	if err != nil {
		return sqlcgen.SshCertificate{}, err
	}
	e.auditLocked(ctx, p.Actor, "ssh.sign", "ssh_certificate", strconv.FormatInt(row.Serial, 10), keyID)
	telemetry.RecordSSHCertIssued(ctx, certType, certType)
	return row, nil
}

func buildSSHUserExtensions(requested []string) map[string]string {
	if len(requested) == 0 {
		return maps.Clone(defaultSSHUserExtensions)
	}
	exts := make(map[string]string, len(requested))
	for _, ext := range requested {
		if ext = strings.TrimSpace(ext); ext != "" {
			exts[ext] = ""
		}
	}
	return exts
}

func (e *Engine) sshSignerLocked(ctx context.Context, role string) (ssh.Signer, error) {
	if s, ok := e.ks.Signer("ssh:" + role); ok {
		return ssh.NewSignerFromKey(s)
	}
	row, err := e.q.GetSSHAuthority(ctx, role)
	if err != nil {
		return nil, fmt.Errorf("ca: ssh %s CA not initialized: %w", role, ErrNotFound)
	}
	signer, err := e.ks.Unwrap([]byte(row.KeyPem))
	if err != nil {
		return nil, fmt.Errorf("ca: unwrap ssh %s CA key: %w", role, err)
	}
	e.ks.PutSigner("ssh:"+role, signer)
	return ssh.NewSignerFromKey(signer)
}

// ListSSHCertificates returns issued SSH certificates.
func (e *Engine) ListSSHCertificates(ctx context.Context, includeRevoked bool) ([]sqlcgen.SshCertificate, error) {
	rows, err := e.q.ListSSHCertificates(ctx)
	if err != nil {
		return nil, err
	}
	if includeRevoked {
		return rows, nil
	}
	out := make([]sqlcgen.SshCertificate, 0, len(rows))
	for i := range rows {
		if !rows[i].RevokedAt.Valid {
			out = append(out, rows[i])
		}
	}
	return out, nil
}

// RevokeSSHCertificate marks an SSH certificate revoked.
func (e *Engine) RevokeSSHCertificate(ctx context.Context, serial int64, actor string) (sqlcgen.SshCertificate, error) {
	ctx, span := telemetry.StartSpan(ctx, "ca.revoke_ssh_certificate", attribute.Int64("ssh.serial", serial))
	defer span.End()

	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.q.RevokeSSHCertificate(ctx, sqlcgen.RevokeSSHCertificateParams{
		RevokedAt: sql.NullString{String: e.now().Format(time.RFC3339), Valid: true},
		Serial:    serial,
	}); err != nil {
		return sqlcgen.SshCertificate{}, err
	}
	telemetry.RecordSSHCertRevoked(ctx)
	e.auditLocked(ctx, actor, "ssh.revoke", "ssh_certificate", strconv.FormatInt(serial, 10), "")
	return e.q.GetSSHCertificate(ctx, serial)
}

// SSHRevokedKeys returns an OpenSSH RevokedKeys file listing the underlying
// public keys of all revoked SSH certificates (compatible with sshd RevokedKeys).
func (e *Engine) SSHRevokedKeys(ctx context.Context) ([]byte, error) {
	rows, err := e.q.ListRevokedSSHCertificates(ctx)
	if err != nil {
		return nil, err
	}
	var sb strings.Builder
	sb.WriteString("# piv-pki OpenSSH RevokedKeys list\n")
	for i := range rows {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rows[i].CertAuthorized))
		if err != nil {
			continue
		}
		if cert, ok := pub.(*ssh.Certificate); ok && cert.Key != nil {
			pub = cert.Key
		}
		fmt.Fprintf(&sb, "# serial=%d key_id=%s\n", rows[i].Serial, rows[i].KeyID)
		sb.Write(ssh.MarshalAuthorizedKey(pub))
	}
	return []byte(sb.String()), nil
}
