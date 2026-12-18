package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// SetAttestationRoots replaces the configured trusted hardware attestation root
// CA certificates (PEM). Pass an empty slice to clear configured roots.
func (e *Engine) SetAttestationRoots(ctx context.Context, rootsPEM []string, actor string) (*Config, error) {
	normalized := make([]string, 0, len(rootsPEM))
	for i, raw := range rootsPEM {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		certs, err := parseAllCertsPEM(trimmed)
		if err != nil {
			return nil, fmt.Errorf("ca: attestation root %d: %w", i, err)
		}
		for _, c := range certs {
			if !c.IsCA {
				return nil, fmt.Errorf("ca: attestation root %q is not a CA certificate", c.Subject.String())
			}
			normalized = append(normalized, encodeCertPEM(c.Raw))
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg == nil {
		return nil, ErrNotInitialized
	}
	e.cfg.AttestationRootsPEM = normalized
	if err := e.saveConfigLocked(ctx); err != nil {
		return nil, err
	}
	e.auditLocked(ctx, actor, "pki.set_attestation_roots", "pki", "attestation", fmt.Sprintf("roots=%d", len(normalized)))

	cp := *e.cfg
	cp.AttestationRootsPEM = slices.Clone(e.cfg.AttestationRootsPEM)
	return &cp, nil
}

func parseAllCertsPEM(s string) ([]*x509.Certificate, error) {
	rest := []byte(s)
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no PEM CERTIFICATE blocks found")
	}
	return out, nil
}

func verifySlotAttestation(slotName string, spkiDER, leafDER []byte, chainDER [][]byte, rootsPEM []string, now time.Time) error {
	if len(rootsPEM) == 0 {
		return fmt.Errorf("ca: slot %s attestation cannot be verified: no trusted attestation roots configured", slotName)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return fmt.Errorf("ca: parse slot %s attestation cert: %w", slotName, err)
	}
	leafSPKI, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return fmt.Errorf("ca: marshal slot %s attestation public key: %w", slotName, err)
	}
	if !bytes.Equal(leafSPKI, spkiDER) {
		return fmt.Errorf("ca: slot %s attestation public key does not match submitted SPKI", slotName)
	}

	roots := x509.NewCertPool()
	for _, rp := range rootsPEM {
		if !roots.AppendCertsFromPEM([]byte(rp)) {
			return errors.New("ca: invalid trusted attestation root PEM")
		}
	}
	var intermediates *x509.CertPool
	if len(chainDER) > 0 {
		intermediates = x509.NewCertPool()
		for i, der := range chainDER {
			ic, err := x509.ParseCertificate(der)
			if err != nil {
				return fmt.Errorf("ca: parse slot %s attestation chain[%d]: %w", slotName, i, err)
			}
			intermediates.AddCert(ic)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return fmt.Errorf("ca: verify slot %s attestation chain: %w", slotName, err)
	}
	return nil
}
