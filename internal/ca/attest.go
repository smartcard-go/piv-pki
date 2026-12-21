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

// Yubico PIV attestation X.509 extension OIDs.
var (
	oidYubicoFirmware   = []int{1, 3, 6, 1, 4, 1, 41482, 3, 3}
	oidYubicoSerial     = []int{1, 3, 6, 1, 4, 1, 41482, 3, 7}
	oidYubicoPolicy     = []int{1, 3, 6, 1, 4, 1, 41482, 3, 8}
	oidYubicoFormFactor = []int{1, 3, 6, 1, 4, 1, 41482, 3, 9}
	oidYubicoFIPS       = []int{1, 3, 6, 1, 4, 1, 41482, 3, 10}
)

// AttestationInfo holds parsed hardware metadata from a PIV slot attestation certificate.
type AttestationInfo struct {
	Firmware    string `json:"firmware,omitempty"`
	Serial      uint64 `json:"serial,omitempty"`
	PINPolicy   string `json:"pin_policy,omitempty"`   // "never", "once", "always"
	TouchPolicy string `json:"touch_policy,omitempty"` // "never", "always", "cached"
	FormFactor  uint8  `json:"form_factor,omitempty"`
	FIPS        bool   `json:"fips,omitempty"`
}

// ParseAttestationInfo extracts Yubico/PIV hardware attestation extensions from cert.
func ParseAttestationInfo(cert *x509.Certificate) AttestationInfo {
	var info AttestationInfo
	if cert == nil {
		return info
	}
	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(oidYubicoFirmware) && len(ext.Value) >= 3:
			info.Firmware = fmt.Sprintf("%d.%d.%d", ext.Value[0], ext.Value[1], ext.Value[2])
		case ext.Id.Equal(oidYubicoSerial):
			// ASN.1 INTEGER tag (0x02), length, big-endian value
			if len(ext.Value) >= 3 && ext.Value[0] == 0x02 {
				n := int(ext.Value[1])
				if n > 0 && n <= 8 && 2+n <= len(ext.Value) {
					var v uint64
					for _, b := range ext.Value[2 : 2+n] {
						v = (v << 8) | uint64(b)
					}
					info.Serial = v
				}
			}
		case ext.Id.Equal(oidYubicoPolicy) && len(ext.Value) >= 2:
			info.PINPolicy = parsePINPolicy(ext.Value[0])
			info.TouchPolicy = parseTouchPolicy(ext.Value[1])
		case ext.Id.Equal(oidYubicoFormFactor) && len(ext.Value) >= 1:
			info.FormFactor = ext.Value[0]
		case ext.Id.Equal(oidYubicoFIPS):
			info.FIPS = true
		}
	}
	return info
}

func parsePINPolicy(b byte) string {
	switch b {
	case 1:
		return "never"
	case 2:
		return "once"
	case 3:
		return "always"
	default:
		return ""
	}
}

func parseTouchPolicy(b byte) string {
	switch b {
	case 1:
		return "never"
	case 2:
		return "always"
	case 3:
		return "cached"
	default:
		return ""
	}
}

// VerifyAttestationPolicy checks that an attestation certificate satisfies
// optional minimum PIN ("once" or "always") and touch ("cached" or "always") policies.
func VerifyAttestationPolicy(info AttestationInfo, requirePIN, requireTouch string) error {
	switch strings.ToLower(strings.TrimSpace(requirePIN)) {
	case "", "none", "never":
	case "once":
		if info.PINPolicy != "once" && info.PINPolicy != "always" {
			return fmt.Errorf("ca: attestation PIN policy %q does not meet minimum %q", info.PINPolicy, "once")
		}
	case "always":
		if info.PINPolicy != "always" {
			return fmt.Errorf("ca: attestation PIN policy %q does not meet minimum %q", info.PINPolicy, "always")
		}
	default:
		return fmt.Errorf("ca: unknown required PIN policy %q", requirePIN)
	}
	switch strings.ToLower(strings.TrimSpace(requireTouch)) {
	case "", "none", "never":
	case "cached":
		if info.TouchPolicy != "cached" && info.TouchPolicy != "always" {
			return fmt.Errorf("ca: attestation touch policy %q does not meet minimum %q", info.TouchPolicy, "cached")
		}
	case "always":
		if info.TouchPolicy != "always" {
			return fmt.Errorf("ca: attestation touch policy %q does not meet minimum %q", info.TouchPolicy, "always")
		}
	default:
		return fmt.Errorf("ca: unknown required touch policy %q", requireTouch)
	}
	return nil
}
