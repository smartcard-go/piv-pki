package pki

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"

	"github.com/smartcard-go/cms"
)

// What a relying party fetches, beside a CA's CRL, under the base URL:
//
//	<CA>.p7c         the certificates issued to the CA: what a certificate
//	                 it issued names, in its authority information access
//	<CA>-issued.p7c  the CA certificates the CA issued: what its own
//	                 certificate names, in its subject information access
//
// Each is a SignedData of the certificates alone, as RFC 5280 §4.2.2.1 has
// such a bundle be.

var (
	oidSubjectInfoAccess = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 11}
	oidCARepository      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 5}
)

// issuedName is the name of the bundle of the CA certificates name issued.
func issuedName(name string) string { return name + "-issued.p7c" }

// PublishCertificates writes each CA's bundles to publish/: the certificates
// issued to it, and those it issued to CAs.
func (p *PKI) PublishCertificates() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	as, err := p.authorities()
	if err != nil {
		return err
	}
	cas, issuer, err := p.caCertificates()
	if err != nil {
		return err
	}
	d := filepath.Join(p.dir, "publish")
	if err := os.MkdirAll(d, 0o755); err != nil { //nolint:gosec // public, as publish/ is
		return err
	}
	for _, a := range as {
		if a.Role != RoleRoot && a.Role != RoleIssuing {
			continue
		}
		var to, by []*x509.Certificate
		for _, c := range cas {
			if bytes.Equal(c.RawSubject, a.Certificate.RawSubject) {
				to = append(to, c)
			}
			if issuer[c] == a.Name && !bytes.Equal(c.RawSubject, a.Certificate.RawSubject) {
				by = append(by, c)
			}
		}
		if err := writeBundle(filepath.Join(d, a.Name+".p7c"), to); err != nil {
			return err
		}
		if a.Role == RoleRoot {
			if err := writeBundle(filepath.Join(d, issuedName(a.Name)), by); err != nil {
				return err
			}
		}
	}
	return nil
}

// caCertificates are every CA certificate the PKI issued, the root's
// included, and the name of the authority that issued each.
func (p *PKI) caCertificates() ([]*x509.Certificate, map[*x509.Certificate]string, error) {
	rs, err := p.records()
	if err != nil {
		return nil, nil, err
	}
	var cas []*x509.Certificate
	issuer := map[*x509.Certificate]string{}
	for i := range rs {
		r := &rs[i]
		if r.Kind != RoleRoot.String() && r.Kind != RoleIssuing.String() {
			continue
		}
		block, _ := pem.Decode([]byte(r.Certificate))
		if block == nil {
			return nil, nil, fmt.Errorf("pki: record %s holds no certificate", r.Serial)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("pki: record %s: %w", r.Serial, err)
		}
		cas = append(cas, cert)
		issuer[cert] = r.Issuer
	}
	return cas, issuer, nil
}

func writeBundle(path string, certs []*x509.Certificate) error {
	der, err := cms.CertificatesOnly(certs...)
	if err != nil {
		return err
	}
	return writeFile(path, der, 0o644)
}

// subjectInfoAccess is the extension that names where the CA certificates a
// CA issued are, RFC 5280 §4.2.2.2: a caRepository URI.
func subjectInfoAccess(u string) (pkix.Extension, error) {
	v, err := asn1.Marshal([]struct {
		Method   asn1.ObjectIdentifier
		Location asn1.RawValue
	}{{oidCARepository, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(u)}}})
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: oidSubjectInfoAccess, Value: v}, nil
}

// keyID is pub's key identifier as RFC 7093 §2 method 1 has it: the leftmost
// 160 bits of the SHA-256 of the subjectPublicKey.
func keyID(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(spki.PublicKey.Bytes)
	return sum[:20], nil
}
