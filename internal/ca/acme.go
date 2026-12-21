package ca

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

// CreateACMEEABKey generates a one-time External Account Binding (EAB)
// credential (kid + base64url HMAC-SHA256 secret) for ACME account registration.
func (e *Engine) CreateACMEEABKey(ctx context.Context, name, actor string) (sqlcgen.AcmeEabKey, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return sqlcgen.AcmeEabKey{}, "", errors.New("ca: EAB key name is required")
	}
	var kidBytes [12]byte
	var secretBytes [32]byte
	_, _ = rand.Read(kidBytes[:])
	_, _ = rand.Read(secretBytes[:])
	kid := "eab_" + base64.RawURLEncoding.EncodeToString(kidBytes[:])
	hmacB64 := base64.RawURLEncoding.EncodeToString(secretBytes[:])
	nowStr := e.now().Format(time.RFC3339)
	if err := e.q.InsertACMEEABKey(ctx, sqlcgen.InsertACMEEABKeyParams{
		Kid:        kid,
		Name:       name,
		HmacKeyB64: hmacB64,
		CreatedAt:  nowStr,
	}); err != nil {
		return sqlcgen.AcmeEabKey{}, "", err
	}
	e.audit(ctx, actor, "acme.create_eab", "acme_eab", kid, name)
	row, err := e.q.GetACMEEABKey(ctx, kid)
	return row, hmacB64, err
}

// RevokeACMEEABKey revokes an unused ACME EAB credential.
func (e *Engine) RevokeACMEEABKey(ctx context.Context, kid, actor string) error {
	if err := e.q.RevokeACMEEABKey(ctx, sqlcgen.RevokeACMEEABKeyParams{
		RevokedAt: sql.NullString{String: e.now().Format(time.RFC3339), Valid: true},
		Kid:       kid,
	}); err != nil {
		return err
	}
	e.audit(ctx, actor, "acme.revoke_eab", "acme_eab", kid, "")
	return nil
}

// IssueACMECert signs an ACME-validated CSR using the active default Issuing CA
// and returns the PEM certificate chain (leaf + issuing CA) and hex serial.
func (e *Engine) IssueACMECert(ctx context.Context, csrDER []byte, dnsNames []string, ipAddrs []net.IP, validityDays int, actor string) (chainPEM []byte, serial string, err error) {
	if validityDays <= 0 {
		validityDays = 90
	}
	now := e.now()
	chainDER, serial, err := e.IssueACMECertDER(ctx, csrDER, dnsNames, ipAddrs, now.Add(-5*time.Minute), now.AddDate(0, 0, validityDays), actor)
	if err != nil {
		return nil, "", err
	}
	var sb strings.Builder
	for _, der := range chainDER {
		sb.WriteString(encodeCertPEM(der))
	}
	return []byte(sb.String()), serial, nil
}

// IssueACMECertDER signs an ACME-validated CSR using the active default Issuing
// CA and returns the raw DER certificate chain (leaf + issuing CA) and hex serial.
func (e *Engine) IssueACMECertDER(ctx context.Context, csrDER []byte, dnsNames []string, ipAddrs []net.IP, notBefore, notAfter time.Time, actor string) (chainDER [][]byte, serial string, err error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, "", fmt.Errorf("ca: parse ACME CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", fmt.Errorf("ca: invalid ACME CSR signature: %w", err)
	}
	if err := validatePublicKeyStrength(csr.PublicKey); err != nil {
		return nil, "", err
	}
	if err := verifyCSRSANsAllowed(csr, dnsNames, ipAddrs); err != nil {
		return nil, "", err
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.requireUnlockedLocked(); err != nil {
		return nil, "", err
	}
	issuer := e.authorities[e.cfg.IssuingCA]
	if issuer == nil || issuer.signer == nil || issuer.cert == nil {
		return nil, "", errors.New("ca: issuing CA is not available")
	}

	now := e.now()
	if notBefore.IsZero() {
		notBefore = now.Add(-5 * time.Minute)
	}
	if notAfter.IsZero() || !notAfter.After(notBefore) {
		notAfter = now.AddDate(0, 0, 90)
	}
	cn := ""
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	} else if len(ipAddrs) > 0 {
		cn = ipAddrs[0].String()
	}
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: cn, Organization: []string{e.cfg.Organization}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		DNSNames:              slices.Clone(dnsNames),
		IPAddresses:           slices.Clone(ipAddrs),
	}
	if u := e.cfg.URL(issuer.row.Name + ".crl"); u != "" {
		tmpl.CRLDistributionPoints = []string{u}
	}
	if u := e.cfg.URL("ocsp"); u != "" {
		tmpl.OCSPServer = []string{u}
	}
	if u := e.cfg.URL(issuer.row.Name + ".p7c"); u != "" {
		tmpl.IssuingCertificateURL = []string{u}
	}

	cert, err := pki.SignCertificate(tmpl, issuer.cert, csr.PublicKey, issuer.signer)
	if err != nil {
		return nil, "", err
	}
	serial = pki.SerialHex(cert.SerialNumber)
	if err := e.recordCertificateLocked(ctx, cert, issuer.row.Name, "acme-tls", "", ""); err != nil {
		return nil, "", err
	}
	e.auditLocked(ctx, actor, "acme.issue", "certificate", serial, strings.Join(dnsNames, ","))
	return [][]byte{cert.Raw, issuer.cert.Raw}, serial, nil
}

func verifyCSRSANsAllowed(csr *x509.CertificateRequest, dnsNames []string, ipAddrs []net.IP) error {
	allowedDNS := make(map[string]bool, len(dnsNames))
	for _, d := range dnsNames {
		allowedDNS[strings.ToLower(d)] = true
	}
	for _, d := range csr.DNSNames {
		if !allowedDNS[strings.ToLower(d)] {
			return fmt.Errorf("ca: CSR DNS name %q not authorized in ACME order", d)
		}
	}
	for _, ip := range csr.IPAddresses {
		if !slices.ContainsFunc(ipAddrs, func(a net.IP) bool { return a.Equal(ip) }) {
			return fmt.Errorf("ca: CSR IP %q not authorized in ACME order", ip.String())
		}
	}
	return nil
}

// GetACMECertChain returns the PEM certificate chain (leaf + issuing CA) for serial.
func (e *Engine) GetACMECertChain(ctx context.Context, serial string) ([]byte, error) {
	row, err := e.q.GetCertificate(ctx, strings.ToUpper(strings.TrimSpace(serial)))
	if err != nil {
		return nil, ErrNotFound
	}
	if iss, issErr := e.q.GetAuthority(ctx, row.Issuer); issErr == nil {
		return []byte(row.CertPem + iss.CertPem), nil
	}
	return []byte(row.CertPem), nil
}

// RevokeCertificateByDER revokes a certificate given its raw DER bytes.
func (e *Engine) RevokeCertificateByDER(ctx context.Context, certDER []byte, reason int32, actor string) error {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("ca: parse certificate DER: %w", err)
	}
	_, err = e.RevokeCertificate(ctx, pki.SerialHex(cert.SerialNumber), reason, actor)
	return err
}
