package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/smartcard-go/piv"
)

// Cardholder is what a card's certificates say of the card and its holder.
type Cardholder struct {
	// Name is the holder's name: the common name of the 9A, 9C and 9D
	// certificates.
	Name string `json:"name"`

	// Email is an rfc822Name in the 9A, 9C and 9D certificates, if any.
	Email string `json:"email,omitempty"`

	// UPN is a Microsoft user principal name in the 9A certificate, for
	// Windows smart card logon, if any.
	UPN string `json:"upn,omitempty"`

	// FASCN names the card, as the CHUID holds it: in the 9A and 9E
	// certificates.
	FASCN piv.FASCN `json:"fascn"`

	// CardUUID names the card: in the 9A and 9E certificates.
	CardUUID uuid.UUID `json:"card_uuid"`

	// CardholderUUID names the holder across cards, if any: in the 9A
	// certificate.
	CardholderUUID uuid.UUID `json:"cardholder_uuid"`

	// Expiry is the card's expiry: no certificate of it outlives it.
	Expiry time.Time `json:"expiry"`

	// Printed is the card's Printed Information, if any.
	Printed *piv.PrintedInformation `json:"printed,omitempty"`
}

// Object identifiers that a template names and Go's x509 package does not.
var (
	oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidExtKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidUPN            = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3} // Microsoft user principal name
)

// subject is a distinguished name of the PKI's: its country and
// organization, and cn.
func (c *Config) subject(cn string) pkix.Name {
	n := pkix.Name{Organization: []string{c.Organization}, CommonName: cn}
	if c.Country != "" {
		n.Country = []string{c.Country}
	}
	return n
}

// rootTemplate is the root CA's certificate: self-signed, a CA with no limit
// on the path below it, which signs certificates and CRLs.
func (c *Config) rootTemplate(name string, now time.Time) (*x509.Certificate, error) {
	t := &x509.Certificate{
		Subject:               c.subject(name),
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(0, 0, c.Validity.Root),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	// Where a relying party finds the CA certificates it issued.
	if u := c.url(issuedName(name)); u != "" {
		sia, err := subjectInfoAccess(u)
		if err != nil {
			return nil, err
		}
		t.ExtraExtensions = append(t.ExtraExtensions, sia)
	}
	return t, nil
}

// issuingTemplate is an issuing CA's certificate: a CA that issues end
// entities only, under every policy the PKI asserts.
func (c *Config) issuingTemplate(name, root string, now time.Time) *x509.Certificate {
	t := &x509.Certificate{
		Subject:               c.subject(name),
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(0, 0, c.Validity.IssuingCA),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		Policies:              []x509.OID{c.Policies.Authentication, c.Policies.CardAuth, c.Policies.Hardware, c.Policies.ContentSigning},
	}
	c.locate(t, root)
	return t
}

// contentSigningTemplate is the content signing certificate: an end entity
// whose key signs the card's CHUID, Security Object and biometrics, as
// FIPS 201-3 §4.2.1 has it, marked so by its extended key usage.
func (c *Config) contentSigningTemplate(name, issuer string, now time.Time) *x509.Certificate {
	eku := piv.OIDContentSigning
	if c.Profile == ProfilePIVI {
		eku = piv.OIDPIVIContentSigning
	}
	t := &x509.Certificate{
		Subject:               c.subject(name),
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(0, 0, c.Validity.ContentSigning),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{eku},
		Policies:              []x509.OID{c.Policies.ContentSigning},
	}
	c.locate(t, issuer)
	if u := c.ocspURL(); u != "" {
		t.OCSPServer = []string{u}
	}
	return t
}

// locate names where a relying party finds the issuer's CRL and certificate:
// its CRL distribution point, and its authority information access.
func (c *Config) locate(t *x509.Certificate, issuer string) {
	if u := c.url(issuer + ".crl"); u != "" {
		t.CRLDistributionPoints = []string{u}
	}
	if u := c.url(issuer + ".p7c"); u != "" {
		t.IssuingCertificateURL = []string{u}
	}
}

// cardTemplate is the certificate for the key in slot of a card of holder's,
// issued by issuer, as FIPS 201-3 §4.2.2 and the PIV-I profile have each
// slot's: its key usage, policy and names. pub is the key's public key.
func (c *Config) cardTemplate(slot piv.Slot, pub crypto.PublicKey, holder *Cardholder, issuer string, now time.Time) (*x509.Certificate, error) {
	if holder.Expiry.IsZero() {
		return nil, errors.New("the card has no expiry")
	}
	t := &x509.Certificate{
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              holder.Expiry,
		BasicConstraintsValid: true,
	}
	c.locate(t, issuer)
	if u := c.ocspURL(); u != "" {
		t.OCSPServer = []string{u}
	}
	var san sanBuilder
	switch slot {
	case piv.SlotAuthentication:
		t.Subject = c.subject(holder.Name)
		t.KeyUsage = x509.KeyUsageDigitalSignature
		t.Policies = []x509.OID{c.Policies.Authentication}
		if err := san.cardIdentity(holder, true); err != nil {
			return nil, err
		}
		san.email(holder.Email)
		if holder.UPN != "" {
			if err := san.otherName(oidUPN, asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(holder.UPN)}); err != nil {
				return nil, err
			}
		}
	case piv.SlotSignature:
		t.Subject = c.subject(holder.Name)
		t.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment
		t.Policies = []x509.OID{c.Policies.Hardware}
		san.email(holder.Email)
	case piv.SlotKeyManagement:
		t.Subject = c.subject(holder.Name)
		t.Policies = []x509.OID{c.Policies.Hardware}
		switch pub.(type) {
		case *rsa.PublicKey:
			t.KeyUsage = x509.KeyUsageKeyEncipherment
		case *ecdsa.PublicKey:
			t.KeyUsage = x509.KeyUsageKeyAgreement
		default:
			return nil, fmt.Errorf("a key management key of type %T", pub)
		}
		san.email(holder.Email)
	case piv.SlotCardAuthentication:
		// The card authentication key needs no PIN, so its certificate names
		// the card, never its holder: FIPS 201-3 §4.2.2.
		t.Subject = c.cardAuthSubject(holder)
		t.KeyUsage = x509.KeyUsageDigitalSignature
		t.Policies = []x509.OID{c.Policies.CardAuth}
		if err := san.cardIdentity(holder, false); err != nil {
			return nil, err
		}
		eku, err := asn1.Marshal([]asn1.ObjectIdentifier{piv.OIDCardAuth})
		if err != nil {
			return nil, err
		}
		// Critical, so that a relying party that knows no id-PIV-cardAuth
		// takes the key for nothing, TLS client authentication included.
		t.ExtraExtensions = append(t.ExtraExtensions, pkix.Extension{Id: oidExtKeyUsage, Critical: true, Value: eku})
	default:
		return nil, fmt.Errorf("slot %v: the PKI issues for 9A, 9C, 9D and 9E", slot)
	}
	if ext, ok, err := san.extension(); err != nil {
		return nil, err
	} else if ok {
		t.ExtraExtensions = append(t.ExtraExtensions, ext)
	}
	return t, nil
}

// cardAuthSubject names the card in its card authentication certificate:
// by the FASC-N under PIV, and by the Card UUID under PIV-I, whose FASC-N is
// the same for every card.
func (c *Config) cardAuthSubject(holder *Cardholder) pkix.Name {
	n := pkix.Name{Organization: []string{c.Organization}}
	if c.Country != "" {
		n.Country = []string{c.Country}
	}
	if c.Profile == ProfilePIVI {
		n.SerialNumber = holder.CardUUID.String()
	} else if b, err := holder.FASCN.MarshalBinary(); err == nil {
		n.SerialNumber = strings.ToUpper(hex.EncodeToString(b))
	}
	return n
}

// sanBuilder builds a subject alternative name extension by hand: Go writes
// no otherName.
type sanBuilder struct {
	names []asn1.RawValue
}

// cardIdentity adds the FASC-N, as a pivFASC-N otherName, and the Card UUID,
// and the Cardholder UUID where withHolder, as urn:uuid URIs: FIPS 201-3
// §4.2.2.
func (b *sanBuilder) cardIdentity(holder *Cardholder, withHolder bool) error {
	fascn, err := holder.FASCN.MarshalBinary()
	if err != nil {
		return fmt.Errorf("the FASC-N: %w", err)
	}
	octets, err := asn1.Marshal(fascn)
	if err != nil {
		return err
	}
	if err := b.otherName(piv.OIDFASCN, asn1.RawValue{FullBytes: octets}); err != nil {
		return err
	}
	if holder.CardUUID == uuid.Nil() {
		return errors.New("no Card UUID")
	}
	b.uri("urn:uuid:" + holder.CardUUID.String())
	if withHolder && holder.CardholderUUID != uuid.Nil() {
		b.uri("urn:uuid:" + holder.CardholderUUID.String())
	}
	return nil
}

// otherName adds an otherName: [0] { type-id, [0] EXPLICIT value }.
func (b *sanBuilder) otherName(typeID asn1.ObjectIdentifier, value asn1.RawValue) error {
	inner, err := asn1.Marshal(value)
	if err != nil {
		return err
	}
	oid, err := asn1.Marshal(typeID)
	if err != nil {
		return err
	}
	explicit, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner})
	if err != nil {
		return err
	}
	b.names = append(b.names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: append(oid, explicit...)})
	return nil
}

// uri adds a uniformResourceIdentifier, [6] IA5String.
func (b *sanBuilder) uri(s string) {
	b.names = append(b.names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(s)})
}

// email adds an rfc822Name, [1] IA5String, where there is one.
func (b *sanBuilder) email(s string) {
	if s != "" {
		b.names = append(b.names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: []byte(s)})
	}
}

// extension is the subject alternative name extension, where there are
// names.
func (b *sanBuilder) extension() (pkix.Extension, bool, error) {
	if len(b.names) == 0 {
		return pkix.Extension{}, false, nil
	}
	v, err := asn1.Marshal(b.names)
	if err != nil {
		return pkix.Extension{}, false, err
	}
	return pkix.Extension{Id: oidSubjectAltName, Value: v}, true, nil
}
