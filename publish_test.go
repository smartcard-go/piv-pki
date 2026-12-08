package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/piv"
)

// bundle is the certificates of the bundle publish/name holds, as CMS
// reads it.
func bundle(t *testing.T, p *PKI, name string) []*x509.Certificate {
	t.Helper()
	der, err := os.ReadFile(filepath.Join(p.Dir(), "publish", name))
	if err != nil {
		t.Fatal(err)
	}
	sd, err := cms.Parse(der)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if len(sd.Signers) != 0 {
		t.Errorf("%s has signers", name)
	}
	if openssl, err := exec.LookPath("openssl"); err == nil {
		out, err := exec.CommandContext(t.Context(), openssl, "pkcs7", "-inform", "DER", "-in", filepath.Join(p.Dir(), "publish", name), "-print_certs", "-noout").CombinedOutput()
		if err != nil {
			t.Errorf("openssl does not read %s: %v\n%s", name, err, out)
		}
	}
	return sd.Certificates
}

func TestPublish(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	names := DefaultNames(time.Now())
	root, issuing := authority(t, p, names.Root), authority(t, p, names.IssuingCA)

	// The root names where the CA certificates it issued are.
	var sia []byte
	for _, e := range root.Certificate.Extensions {
		if e.Id.Equal(oidSubjectInfoAccess) {
			sia = e.Value
		}
	}
	var access []struct {
		Method   asn1.ObjectIdentifier
		Location asn1.RawValue
	}
	if _, err := asn1.Unmarshal(sia, &access); err != nil || len(access) != 1 || !access[0].Method.Equal(oidCARepository) ||
		string(access[0].Location.Bytes) != "http://pki.example.com/piv/"+names.Root+"-issued.p7c" {
		t.Errorf("the root's subject information access: %+v, %v", access, err)
	}

	for name, want := range map[string]*x509.Certificate{
		names.Root + ".p7c":        root.Certificate,    // issued to the root: itself
		names.IssuingCA + ".p7c":   issuing.Certificate, // issued to the issuing CA
		names.Root + "-issued.p7c": issuing.Certificate, // the CA certificates the root issued
	} {
		got := bundle(t, p, name)
		if len(got) != 1 || !got[0].Equal(want) {
			t.Errorf("%s holds %d certificates, not %v's", name, len(got), want.Subject)
		}
	}
	if _, err := os.Stat(filepath.Join(p.Dir(), "publish", names.IssuingCA+"-issued.p7c")); err == nil {
		t.Error("the issuing CA, which issues no CA, has a bundle of them")
	}
}

// End entities name their key, as CAs do, and the key of their issuer.
func TestKeyIdentifiers(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	issuing := authority(t, p, p.config.IssuingCA)
	signer := authority(t, p, p.config.ContentSigning)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	card := issueCard(t, p, piv.SlotAuthentication, key.Public(), testHolder(t))
	for _, cert := range []*x509.Certificate{signer.Certificate, card} {
		want, err := keyID(cert.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(cert.SubjectKeyId, want) || len(want) != 20 {
			t.Errorf("%v: subject key identifier %x, not %x", cert.Subject, cert.SubjectKeyId, want)
		}
		if !bytes.Equal(cert.AuthorityKeyId, issuing.Certificate.SubjectKeyId) {
			t.Errorf("%v: authority key identifier %x, not the issuing CA's %x", cert.Subject, cert.AuthorityKeyId, issuing.Certificate.SubjectKeyId)
		}
	}
}
