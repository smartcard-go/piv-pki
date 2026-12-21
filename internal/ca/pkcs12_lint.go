package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	zx509 "github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3"
	"github.com/zmap/zlint/v3/lint"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
	"github.com/smartcard-go/piv-pki/internal/keystore"
)

// PKCS12Params describes a PKCS#12 (.p12) issuance request for non-PIV devices.
type PKCS12Params struct {
	CommonName   string
	Email        string
	DNSNames     []string
	Kind         string
	ValidityDays int32
	Passphrase   string
	Actor        string
}

// IssuePKCS12 generates an ephemeral ECDSA P-384 keypair, signs a certificate
// using the requested template, and bundles the key, leaf cert, and CA chain
// into a modern AES-256-CBC/SHA-256 PKCS#12 (.p12) archive. The private key is
// never stored on the server.
func (e *Engine) IssuePKCS12(ctx context.Context, p *PKCS12Params) (certRec sqlcgen.Certificate, p12DER []byte, filename string, err error) {
	if len(p.Passphrase) < 8 {
		return sqlcgen.Certificate{}, nil, "", errors.New("ca: PKCS#12 passphrase must be at least 8 characters")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return sqlcgen.Certificate{}, nil, "", err
	}
	csrTmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: strings.TrimSpace(p.CommonName)},
		DNSNames: p.DNSNames,
	}
	if email := strings.TrimSpace(p.Email); email != "" {
		csrTmpl.EmailAddresses = []string{email}
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, priv)
	if err != nil {
		return sqlcgen.Certificate{}, nil, "", err
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))

	rec, err := e.IssueCSR(ctx, csrPEM, p.Kind, p.ValidityDays, p.Actor)
	if err != nil {
		return sqlcgen.Certificate{}, nil, "", err
	}
	leaf, err := parseCertPEM(rec.CertPem)
	if err != nil {
		return sqlcgen.Certificate{}, nil, "", err
	}

	var chain []*x509.Certificate
	e.mu.RLock()
	if iss := e.authorities[rec.Issuer]; iss != nil && iss.cert != nil {
		chain = append(chain, iss.cert)
		if root := e.authorities[iss.row.Issuer]; root != nil && root.cert != nil && root.row.Name != iss.row.Name {
			chain = append(chain, root.cert)
		}
	}
	e.mu.RUnlock()

	p12DER, err = pkcs12.Modern.Encode(priv, leaf, chain, p.Passphrase)
	if err != nil {
		return sqlcgen.Certificate{}, nil, "", fmt.Errorf("ca: encode PKCS#12: %w", err)
	}
	safeName := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, strings.TrimSpace(p.CommonName))
	if safeName == "" {
		safeName = rec.Serial
	}
	e.Audit(ctx, p.Actor, "cert.issue_pkcs12", "certificate", rec.Serial, "kind="+p.Kind)
	return rec, p12DER, safeName + ".p12", nil
}

// LintFinding represents a single zlint warning or error on a certificate.
type LintFinding struct {
	Name   string
	Status string
	Detail string
}

// LintReport summarizes zlint/v3 RFC 5280 compliance results for a certificate.
type LintReport struct {
	Serial     string
	ErrorCount int32
	WarnCount  int32
	Findings   []LintFinding
}

// LintCertificate runs github.com/zmap/zlint/v3 against a stored certificate.
func (e *Engine) LintCertificate(ctx context.Context, serial string) (LintReport, error) {
	rec, err := e.q.GetCertificate(ctx, strings.ToUpper(strings.TrimSpace(serial)))
	if err != nil {
		return LintReport{}, ErrNotFound
	}
	cert, err := parseCertPEM(rec.CertPem)
	if err != nil {
		return LintReport{}, err
	}
	zcert, err := zx509.ParseCertificate(cert.Raw)
	if err != nil {
		return LintReport{}, fmt.Errorf("ca: parse certificate for zlint: %w", err)
	}
	res := zlint.LintCertificate(zcert)
	rep := LintReport{Serial: rec.Serial}
	for name, r := range res.Results {
		switch r.Status {
		case lint.Error, lint.Fatal:
			rep.ErrorCount++
			rep.Findings = append(rep.Findings, LintFinding{Name: name, Status: r.Status.String(), Detail: r.Details})
		case lint.Warn:
			rep.WarnCount++
			rep.Findings = append(rep.Findings, LintFinding{Name: name, Status: r.Status.String(), Detail: r.Details})
		case lint.Reserved, lint.NA, lint.NE, lint.Pass, lint.Notice:
		}
	}
	sort.Slice(rep.Findings, func(i, j int) bool {
		if rep.Findings[i].Status != rep.Findings[j].Status {
			return rep.Findings[i].Status < rep.Findings[j].Status
		}
		return rep.Findings[i].Name < rep.Findings[j].Name
	})
	return rep, nil
}

// SetCardManagementKey encrypts a per-card PIV management key (16/24/32 bytes
// hex) under the active CA passphrase and stores it on the card record.
func (e *Engine) SetCardManagementKey(ctx context.Context, cardUUID, keyHex, actor string) error {
	raw, err := hex.DecodeString(strings.TrimSpace(keyHex))
	if err != nil || (len(raw) != 16 && len(raw) != 24 && len(raw) != 32) {
		return errors.New("ca: management key must be 16, 24, or 32 bytes of hex")
	}
	defer clear(raw)

	sealer, ok := e.ks.(keystore.SecretSealer)
	if !ok {
		return errors.New("ca: active keystore does not support secret sealing")
	}
	enc, err := sealer.SealData(raw)
	if err != nil {
		return err
	}
	if err := e.q.UpdateCardMgmtKey(ctx, sqlcgen.UpdateCardMgmtKeyParams{
		MgmtKeyEnc: enc,
		UpdatedAt:  e.now().Format(time.RFC3339),
		CardUuid:   cardUUID,
	}); err != nil {
		return err
	}
	e.Audit(ctx, actor, "card.set_mgmt_key", "card", cardUUID, fmt.Sprintf("bytes=%d", len(raw)))
	return nil
}

// GetCardManagementKey decrypts and returns a card's escrowed PIV management
// key hex, recording an audit entry.
func (e *Engine) GetCardManagementKey(ctx context.Context, cardUUID, actor string) (string, error) {
	card, err := e.q.GetCard(ctx, cardUUID)
	if err != nil {
		return "", ErrNotFound
	}
	if len(card.MgmtKeyEnc) == 0 {
		return "", ErrNotFound
	}
	sealer, ok := e.ks.(keystore.SecretSealer)
	if !ok {
		return "", errors.New("ca: active keystore does not support secret sealing")
	}
	raw, err := sealer.OpenData(card.MgmtKeyEnc)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	e.Audit(ctx, actor, "card.get_mgmt_key", "card", cardUUID, "")
	return strings.ToUpper(hex.EncodeToString(raw)), nil
}
