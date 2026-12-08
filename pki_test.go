package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/smartcard-go/piv"

	"github.com/smartcard-go/piv-pki/internal/pkcs8"
)

func passphrase(name string) ([]byte, error) { return []byte("pass-" + name), nil }

// TestMain keeps the keys' encryption cheap: a test's keys need no
// protection, and every test makes a PKI.
func TestMain(m *testing.M) {
	pkcs8.Iterations = 1000
	os.Exit(m.Run())
}

func testConfig(profile Profile) Config {
	c := DefaultConfig(profile, "Example Org")
	c.Country = "SE"
	c.BaseURL = "http://pki.example.com/piv"
	if profile == ProfilePIV {
		c.FASCN = FASCNCodes{AgencyCode: "1234", SystemCode: "5678"}
	}
	return c
}

// newPKI is a PKI made from scratch in a directory of the test's.
func newPKI(t *testing.T, profile Profile) *PKI {
	t.Helper()
	c := testConfig(profile)
	p, err := Init(t.TempDir(), &c, DefaultNames(time.Now()), passphrase)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func authority(t *testing.T, p *PKI, name string) *Authority {
	t.Helper()
	a, err := p.Authority(name)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestInit(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	names := DefaultNames(time.Now())
	root, issuing, signer := authority(t, p, names.Root), authority(t, p, names.IssuingCA), authority(t, p, names.ContentSigning)

	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root.Certificate)
	intermediates.AddCert(issuing.Certificate)
	if _, err := signer.Certificate.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Errorf("the content signing key does not chain to the root: %v", err)
	}

	if !issuing.Certificate.IsCA || issuing.Certificate.MaxPathLen != 0 || !issuing.Certificate.MaxPathLenZero {
		t.Error("the issuing CA is not a CA of path length 0")
	}
	pol := p.Config().Policies
	for _, o := range []x509.OID{pol.Authentication, pol.CardAuth, pol.Hardware, pol.ContentSigning} {
		if !slices.ContainsFunc(issuing.Certificate.Policies, o.Equal) {
			t.Errorf("the issuing CA does not assert %v", o)
		}
	}
	if !slices.ContainsFunc(signer.Certificate.UnknownExtKeyUsage, piv.OIDContentSigning.Equal) {
		t.Error("the content signing key has no id-PIV-content-signing")
	}
	if want := "http://pki.example.com/piv/" + names.IssuingCA + ".crl"; !slices.Equal(signer.Certificate.CRLDistributionPoints, []string{want}) {
		t.Errorf("the content signing certificate's CRL is at %v, not %s", signer.Certificate.CRLDistributionPoints, want)
	}
	if want := "http://pki.example.com/piv/" + names.Root + ".p7c"; !slices.Equal(issuing.Certificate.IssuingCertificateURL, []string{want}) {
		t.Errorf("the issuing CA's issuer is at %v, not %s", issuing.Certificate.IssuingCertificateURL, want)
	}
	if _, ok := root.Certificate.PublicKey.(*ecdsa.PublicKey); !ok || root.Certificate.PublicKey.(*ecdsa.PublicKey).Curve != elliptic.P384() {
		t.Error("the root's key is not P-384")
	}

	checkFirstCRLs(t, p, root, issuing)

	rs, err := p.Records()
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 3 {
		t.Errorf("%d records, not the root's, the issuing CA's and the content signing key's", len(rs))
	}

	checkKeysEncrypted(t, p, names.Root)

	// It opens again, its policies whole.
	again, err := Open(p.Dir(), passphrase)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Config().Policies.Authentication.Equal(pol.Authentication) {
		t.Errorf("the authentication policy reads back as %v, not %v", again.Config().Policies.Authentication, pol.Authentication)
	}
	c := testConfig(ProfilePIV)
	if _, err := Init(p.Dir(), &c, names, passphrase); !errors.Is(err, ErrExists) {
		t.Errorf("init over a PKI: %v", err)
	}
}

// checkFirstCRLs checks each CA's first CRL: signed, numbered 1, naming
// where it is published.
func checkFirstCRLs(t *testing.T, p *PKI, cas ...*Authority) {
	t.Helper()
	for _, a := range cas {
		der, err := os.ReadFile(filepath.Join(p.Dir(), "publish", a.Name+".crl"))
		if err != nil {
			t.Fatal(err)
		}
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			t.Fatal(err)
		}
		if err := crl.CheckSignatureFrom(a.Certificate); err != nil {
			t.Errorf("the CRL of %s: %v", a.Name, err)
		}
		if crl.Number.Int64() != 1 {
			t.Errorf("the CRL of %s is number %v", a.Name, crl.Number)
		}
		if !slices.ContainsFunc(crl.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidIssuingDistributionPoint) && e.Critical }) {
			t.Errorf("the CRL of %s names no issuing distribution point", a.Name)
		}
	}
}

// checkKeysEncrypted checks that the root's key is encrypted, and that
// another passphrase does not open it.
func checkKeysEncrypted(t *testing.T, p *PKI, root string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(p.Dir(), "ca", root, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("ENCRYPTED PRIVATE KEY")) {
		t.Error("the root's key is not encrypted")
	}
	wrong, err := Open(p.Dir(), func(string) ([]byte, error) { return []byte("wrong"), nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := wrong.Signer(root); err == nil {
		t.Error("a wrong passphrase opened the root's key")
	}
}

func TestConfigRefuses(t *testing.T) {
	for name, edit := range map[string]func(*Config){
		"https":           func(c *Config) { c.BaseURL = "https://pki.example.com" },
		"agency code":     func(c *Config) { c.FASCN.AgencyCode = "12" },
		"six years":       func(c *Config) { c.Validity.Card = 7 * 365 },
		"no organization": func(c *Config) { c.Organization = "" },
		"algorithm":       func(c *Config) { c.Algorithms.CA = Algorithm(99) },
	} {
		c := testConfig(ProfilePIV)
		edit(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	c := testConfig(ProfilePIVI)
	if err := c.Validate(); err != nil {
		t.Errorf("PIV-I: %v", err)
	}
	c.FASCN.AgencyCode = "1234"
	if err := c.Validate(); err == nil {
		t.Error("a PIV-I PKI with an agency code of its own")
	}
}

func TestRevoke(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	names := DefaultNames(time.Now())
	signer := authority(t, p, names.ContentSigning)
	serial := serialHex(signer.Certificate.SerialNumber)

	if _, err := p.Revoke(serial, ReasonSuperseded); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Revoke(serial, ReasonSuperseded); !errors.Is(err, ErrRevoked) {
		t.Errorf("revoked twice: %v", err)
	}
	der, err := p.CRL(names.IssuingCA, DefaultCRLValidity)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	if crl.Number.Int64() != 2 || len(crl.RevokedCertificateEntries) != 1 ||
		crl.RevokedCertificateEntries[0].SerialNumber.Cmp(signer.Certificate.SerialNumber) != 0 ||
		crl.RevokedCertificateEntries[0].ReasonCode != int(ReasonSuperseded) {
		t.Errorf("CRL %v lists %+v", crl.Number, crl.RevokedCertificateEntries)
	}

	root := authority(t, p, names.Root)
	if _, err := p.Revoke(serialHex(root.Certificate.SerialNumber), ReasonKeyCompromise); err == nil {
		t.Error("the root was revoked")
	}
	if _, err := p.Revoke("1234", ReasonKeyCompromise); !errors.Is(err, ErrNotIssued) {
		t.Errorf("a serial never issued: %v", err)
	}
	if _, err := p.CRL(names.ContentSigning, DefaultCRLValidity); err == nil {
		t.Error("the content signing key signed a CRL")
	}
}

func testHolder(t *testing.T) *Cardholder {
	t.Helper()
	return &Cardholder{
		Name:           "A. Person",
		Email:          "a.person@example.com",
		UPN:            "aperson@example.com",
		FASCN:          piv.FASCN{AgencyCode: "1234", SystemCode: "5678", CredentialNumber: "000001", CredentialSeries: "0", CredentialIssue: "1", PersonIdentifier: "0000000001", OrgCategory: "1", OrgIdentifier: "1234", Association: "1"},
		CardUUID:       uuid.NewV4(),
		CardholderUUID: uuid.NewV4(),
		Expiry:         time.Now().AddDate(5, 0, 0).Truncate(24 * time.Hour),
	}
}

// issueCard issues a certificate for a new key in slot of holder's card, as
// the issuing CA.
func issueCard(t *testing.T, p *PKI, slot piv.Slot, pub crypto.PublicKey, holder *Cardholder) *x509.Certificate {
	t.Helper()
	key, issuer, err := p.Signer(p.Config().IssuingCA)
	if err != nil {
		t.Fatal(err)
	}
	tmpl, err := p.config.cardTemplate(slot, pub, holder, issuer.Name, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := p.issue(issuer, key, tmpl, pub, &Record{Kind: strings.ToLower(slot.String()[:2]), CardUUID: holder.CardUUID.String()})
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestCardCertificates(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	holder := testHolder(t)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pol := p.Config().Policies
	for _, tc := range []struct {
		slot   piv.Slot
		usage  x509.KeyUsage
		policy x509.OID
	}{
		{piv.SlotAuthentication, x509.KeyUsageDigitalSignature, pol.Authentication},
		{piv.SlotSignature, x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment, pol.Hardware},
		{piv.SlotKeyManagement, x509.KeyUsageKeyAgreement, pol.Hardware},
		{piv.SlotCardAuthentication, x509.KeyUsageDigitalSignature, pol.CardAuth},
	} {
		cert := issueCard(t, p, tc.slot, ec.Public(), holder)
		if cert.KeyUsage != tc.usage {
			t.Errorf("%v: key usage %v, not %v", tc.slot, cert.KeyUsage, tc.usage)
		}
		if len(cert.Policies) != 1 || !cert.Policies[0].Equal(tc.policy) {
			t.Errorf("%v: policies %v", tc.slot, cert.Policies)
		}
		if cert.NotAfter.After(holder.Expiry) {
			t.Errorf("%v: outlives the card", tc.slot)
		}
		identity := tc.slot == piv.SlotAuthentication || tc.slot == piv.SlotCardAuthentication
		if got := fascnOf(t, cert); identity != (got != nil) {
			t.Errorf("%v: FASC-N %x", tc.slot, got)
		} else if identity {
			want, _ := holder.FASCN.MarshalBinary()
			if !bytes.Equal(got, want) {
				t.Errorf("%v: FASC-N %x, not %x", tc.slot, got, want)
			}
			if !slices.ContainsFunc(cert.URIs, func(u *url.URL) bool { return u.String() == "urn:uuid:"+holder.CardUUID.String() }) {
				t.Errorf("%v: no Card UUID in %v", tc.slot, cert.URIs)
			}
		}
		if tc.slot == piv.SlotCardAuthentication {
			if cert.Subject.CommonName != "" || cert.Subject.SerialNumber == "" {
				t.Errorf("9E names %v", cert.Subject)
			}
			if !slices.ContainsFunc(cert.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidExtKeyUsage) && e.Critical }) ||
				!slices.ContainsFunc(cert.UnknownExtKeyUsage, piv.OIDCardAuth.Equal) {
				t.Error("9E has no critical id-PIV-cardAuth")
			}
			if len(cert.EmailAddresses) > 0 {
				t.Error("9E names the holder's email")
			}
		} else if !slices.Equal(cert.EmailAddresses, []string{holder.Email}) {
			t.Errorf("%v: email %v", tc.slot, cert.EmailAddresses)
		}
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if cert := issueCard(t, p, piv.SlotKeyManagement, rk.Public(), holder); cert.KeyUsage != x509.KeyUsageKeyEncipherment {
		t.Errorf("an RSA 9D key: key usage %v", cert.KeyUsage)
	}

	// The card's certificates are revoked together.
	rs, err := p.RevokeCard(holder.CardUUID.String(), ReasonKeyCompromise)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 5 {
		t.Errorf("revoked %d certificates of the card, not 5", len(rs))
	}
}

// PIV-I names the card authentication certificate by the Card UUID, and its
// content signing key by the PIV-I content signing purpose.
func TestPIVI(t *testing.T) {
	p := newPKI(t, ProfilePIVI)
	holder := testHolder(t)
	holder.FASCN.AgencyCode, holder.FASCN.SystemCode, holder.FASCN.CredentialNumber = piviAgencyCode, piviSystemCode, piviCredentialNumber
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := issueCard(t, p, piv.SlotCardAuthentication, ec.Public(), holder)
	if cert.Subject.SerialNumber != holder.CardUUID.String() {
		t.Errorf("9E names %q, not the Card UUID", cert.Subject.SerialNumber)
	}
	signer := authority(t, p, DefaultNames(time.Now()).ContentSigning)
	if !slices.ContainsFunc(signer.Certificate.UnknownExtKeyUsage, piv.OIDPIVIContentSigning.Equal) {
		t.Error("the PIV-I content signing certificate has no id-fpki-pivi-content-signing")
	}
}

// fascnOf is the FASC-N a certificate's subject alternative name holds, as a
// pivFASC-N otherName, or nil.
func fascnOf(t *testing.T, cert *x509.Certificate) []byte {
	t.Helper()
	for _, e := range cert.Extensions {
		if !e.Id.Equal(oidSubjectAltName) {
			continue
		}
		var names []asn1.RawValue
		if _, err := asn1.Unmarshal(e.Value, &names); err != nil {
			t.Fatal(err)
		}
		for _, n := range names {
			if n.Class != asn1.ClassContextSpecific || n.Tag != 0 {
				continue
			}
			var other struct {
				ID    asn1.ObjectIdentifier
				Value asn1.RawValue `asn1:"explicit,tag:0"`
			}
			if _, err := asn1.UnmarshalWithParams(n.FullBytes, &other, "tag:0"); err != nil {
				t.Fatal(err)
			}
			if other.ID.Equal(piv.OIDFASCN) {
				var fascn []byte
				if _, err := asn1.Unmarshal(other.Value.Bytes, &fascn); err != nil {
					t.Fatal(err)
				}
				return fascn
			}
		}
	}
	return nil
}
