package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"image"
	"math/big"
	"strings"
	"time"

	"github.com/smartcard-go/piv"
)

// SerialHex formats a certificate serial number as uppercase hex.
func SerialHex(n *big.Int) string { return serialHex(n) }

// Generate creates a new private key for algorithm a.
func (a Algorithm) Generate() (crypto.Signer, error) { return a.generate() }

// HashFor returns the appropriate digest algorithm for cert's key.
func HashFor(cert *x509.Certificate) crypto.Hash { return hashFor(cert) }

// URL returns the configured base URL joined with name.
func (c *Config) URL(name string) string { return c.url(name) }

// RootTemplate returns the X.509 template for a root CA certificate.
func (c *Config) RootTemplate(name string, now time.Time) (*x509.Certificate, error) {
	return c.rootTemplate(name, now)
}

// IssuingTemplate returns the X.509 template for an issuing CA certificate.
func (c *Config) IssuingTemplate(name, root string, now time.Time) *x509.Certificate {
	return c.issuingTemplate(name, root, now)
}

// ContentSigningTemplate returns the X.509 template for a PIV content-signing certificate.
func (c *Config) ContentSigningTemplate(name, issuer string, now time.Time) *x509.Certificate {
	return c.contentSigningTemplate(name, issuer, now)
}

// OCSPResponderTemplate returns the X.509 template for a delegated OCSP responder certificate.
func (c *Config) OCSPResponderTemplate(name, issuer string, now time.Time) (*x509.Certificate, error) {
	return c.ocspResponderTemplate(name, issuer, now)
}

// CardTemplate returns the FIPS 201-3 X.509 template for a PIV card slot.
func (c *Config) CardTemplate(slot piv.Slot, pub crypto.PublicKey, holder *Cardholder, issuer string, now time.Time) (*x509.Certificate, error) {
	return c.cardTemplate(slot, pub, holder, issuer, now)
}

// SignCertificate assigns a random 128-bit positive serial and SKI if missing,
// then signs tmpl with issuerKey.
func SignCertificate(tmpl, parent *x509.Certificate, pub crypto.PublicKey, issuerKey crypto.Signer) (*x509.Certificate, error) {
	if tmpl.SerialNumber == nil {
		limit := new(big.Int).Lsh(big.NewInt(1), 127)
		s, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, err
		}
		if s.Sign() <= 0 {
			s.SetInt64(1)
		}
		tmpl.SerialNumber = s
	}
	if len(tmpl.SubjectKeyId) == 0 {
		ski, err := keyID(pub)
		if err != nil {
			return nil, err
		}
		tmpl.SubjectKeyId = ski
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, issuerKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// BuildFacialImage encodes, scales to budget, and CBEFF-signs a facial portrait.
func BuildFacialImage(img image.Image, format FacialFormat, budget int, chuid *piv.CHUID, cert *x509.Certificate, key crypto.Signer, now time.Time) (piv.FacialImage, FacialImageInfo, error) {
	return facialImage(img, format, budget, chuid, cert, key, hashFor(cert), now)
}

// BuildFingerprints CBEFF-signs an INCITS 378 fingerprint minutiae record.
func BuildFingerprints(minutiae []byte, chuid *piv.CHUID, cert *x509.Certificate, key crypto.Signer, now time.Time) (piv.Fingerprints, error) {
	return fingerprints(minutiae, chuid, cert, key, hashFor(cert), now)
}

// BuildCRL signs a full or delta CRL (when baseCRLNumber > 0) for issuer.
func (c *Config) BuildCRL(issuerName string, issuer *x509.Certificate, key crypto.Signer, number, baseCRLNumber int64, entries []x509.RevocationListEntry, now time.Time, validFor time.Duration) ([]byte, error) {
	tmpl := &x509.RevocationList{
		Number:                    big.NewInt(number),
		ThisUpdate:                now,
		NextUpdate:                now.Add(validFor),
		RevokedCertificateEntries: entries,
	}
	if u := c.url(issuerName + ".crl"); u != "" && baseCRLNumber == 0 {
		if ext, err := issuingDistributionPoint(u); err == nil {
			tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, ext)
		}
	}
	if baseCRLNumber > 0 {
		// RFC 5280 §5.2.4 deltaCRLIndicator (2.5.29.27), critical.
		val, err := asn1.Marshal(baseCRLNumber)
		if err != nil {
			return nil, err
		}
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{
			Id:       asn1.ObjectIdentifier{2, 5, 29, 27},
			Critical: true,
			Value:    val,
		})
	}
	return x509.CreateRevocationList(rand.Reader, tmpl, issuer, key)
}

// ErrOfflineAuthority is returned when attempting to sign with an offline authority.
var ErrOfflineAuthority = errors.New("pki: authority is offline")

// IssuedBundleName returns the AIA/SIA bundle filename for an authority.
func IssuedBundleName(name string) string { return issuedName(name) }

// FormatSlot returns a lowercase two-hex-digit PIV slot name (e.g. "9a").
func FormatSlot(s piv.Slot) string { return fmt.Sprintf("%02x", byte(s)) }

// ParseSlot parses a standard PIV slot name ("9a", "9c", "9d", "9e").
func ParseSlot(s string) (piv.Slot, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "9a":
		return piv.SlotAuthentication, nil
	case "9c":
		return piv.SlotSignature, nil
	case "9d":
		return piv.SlotKeyManagement, nil
	case "9e":
		return piv.SlotCardAuthentication, nil
	default:
		return 0, fmt.Errorf("unsupported PIV slot %q", s)
	}
}

// ParseAlgorithm parses a key algorithm name, falling back to def if unrecognized.
func ParseAlgorithm(s string, def Algorithm) Algorithm {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "p256", "eccp256":
		return ECCP256
	case "p384", "eccp384":
		return ECCP384
	case "rsa2048":
		return RSA2048
	case "rsa3072":
		return RSA3072
	case "mldsa65", "ml-dsa-65":
		return MLDSA65
	case "mldsa87", "ml-dsa-87":
		return MLDSA87
	default:
		return def
	}
}

// PIVAlgorithm maps an algorithm name to the corresponding piv.Algorithm.
func PIVAlgorithm(s string) piv.Algorithm {
	switch ParseAlgorithm(s, ECCP256) {
	case ECCP384:
		return piv.ECCP384
	case RSA2048:
		return piv.RSA2048
	case RSA3072:
		return piv.RSA3072
	default:
		return piv.ECCP256
	}
}
