package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// DefaultCRLValidity is how long a CRL lasts: its next update is due within
// it.
const DefaultCRLValidity = 30 * 24 * time.Hour

var oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}

// CRL signs the next CRL of the CA named name: every certificate it issued
// that is revoked, valid for validFor but never past the CA's expiry. It is
// written to publish/<name>.crl, and returned, DER.
func (p *PKI) CRL(name string, validFor time.Duration) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key, a, err := p.signerByName(name)
	if err != nil {
		return nil, err
	}
	return p.crl(a, key, validFor)
}

func (p *PKI) crl(a *Authority, key crypto.Signer, validFor time.Duration) ([]byte, error) {
	if a.Role != RoleRoot && a.Role != RoleIssuing {
		return nil, fmt.Errorf("pki: %q is a %s, which signs no CRL", a.Name, a.Role)
	}
	now := p.now()
	if !now.Before(a.Certificate.NotAfter) {
		return nil, fmt.Errorf("pki: %q expired on %s, and signs no more CRLs", a.Name, a.Certificate.NotAfter.Format(time.DateOnly))
	}
	rs, err := p.records()
	if err != nil {
		return nil, err
	}
	list := &x509.RevocationList{
		Number:     big.NewInt(a.CRLNumber + 1),
		ThisUpdate: now,
		NextUpdate: now.Add(validFor),
	}
	if list.NextUpdate.After(a.Certificate.NotAfter) {
		list.NextUpdate = a.Certificate.NotAfter
	}
	for i := range rs {
		r := &rs[i]
		if r.Issuer != a.Name || r.Revoked == nil || r.Kind == RoleRoot.String() {
			continue
		}
		n, ok := new(big.Int).SetString(r.Serial, 16)
		if !ok {
			return nil, fmt.Errorf("pki: record %q: a malformed serial", r.Serial)
		}
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber:   n,
			RevocationTime: r.Revoked.Time,
			ReasonCode:     int(r.Revoked.Reason),
		})
	}
	if u := p.config.url(a.Name + ".crl"); u != "" {
		ext, err := issuingDistributionPoint(u)
		if err != nil {
			return nil, err
		}
		list.ExtraExtensions = append(list.ExtraExtensions, ext)
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, a.Certificate, key)
	if err != nil {
		return nil, fmt.Errorf("pki: the CRL of %q: %w", a.Name, err)
	}
	a.CRLNumber++
	if err := writeJSON(filepath.Join(p.dir, "ca", a.Name, "authority.json"), a, 0o644); err != nil {
		return nil, err
	}
	// What is published is public, and a web server running as a user of
	// its own serves it.
	d := filepath.Join(p.dir, "publish")
	if err := os.MkdirAll(d, 0o755); err != nil { //nolint:gosec // see above
		return nil, err
	}
	return der, writeFile(filepath.Join(d, a.Name+".crl"), der, 0o644)
}

// issuingDistributionPoint is the critical extension that names where a CRL
// is published, RFC 5280 §5.2.5: distributionPoint [0] { fullName [0] {
// uniformResourceIdentifier [6] u } }.
func issuingDistributionPoint(u string) (pkix.Extension, error) {
	uri, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(u)})
	if err != nil {
		return pkix.Extension{}, err
	}
	fullName, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: uri})
	if err != nil {
		return pkix.Extension{}, err
	}
	point, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: fullName})
	if err != nil {
		return pkix.Extension{}, err
	}
	v, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: point})
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: oidIssuingDistributionPoint, Critical: true, Value: v}, nil
}
