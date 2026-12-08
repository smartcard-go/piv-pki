package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/smartcard-go/piv"
)

// server serves p over HTTP, and is its base URL.
func server(t *testing.T, p *PKI) string {
	t.Helper()
	h, err := p.Handler()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL + "/piv" // testConfig's base URL's path
}

// askOCSP posts req to the OCSP responder at base, and is the answer.
func askOCSP(t *testing.T, base string, req []byte) []byte {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+"/ocsp", bytes.NewReader(req))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/ocsp-request")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "application/ocsp-response" {
		t.Errorf("answered with %q", resp.Header.Get("Content-Type"))
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// getOCSP asks the OCSP responder at base by GET, and is the answer.
func getOCSP(t *testing.T, base string, req []byte) []byte {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/ocsp/"+base64.StdEncoding.EncodeToString(req), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestOCSP(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	base := server(t, p)
	issuing := authority(t, p, p.config.IssuingCA)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	card := issueCard(t, p, piv.SlotAuthentication, key.Public(), testHolder(t))
	if !slices.Equal(card.OCSPServer, []string{"http://pki.example.com/piv/ocsp"}) {
		t.Errorf("the card certificate names OCSP at %v", card.OCSPServer)
	}

	req, err := ocsp.CreateRequest(card, issuing.Certificate, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ocsp.ParseResponseForCert(askOCSP(t, base, req), card, issuing.Certificate)
	if err != nil || resp.Status != ocsp.Good {
		t.Fatalf("a certificate issued: %+v, %v", resp, err)
	}
	if resp.Certificate == nil || !slices.Contains(resp.Certificate.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) {
		t.Error("the response is not a delegated responder's")
	}
	if resp.NextUpdate.Sub(resp.ThisUpdate) != DefaultOCSPValidity {
		t.Errorf("the response lasts %v", resp.NextUpdate.Sub(resp.ThisUpdate))
	}

	// The same, by GET.
	if resp, err := ocsp.ParseResponseForCert(getOCSP(t, base, req), card, issuing.Certificate); err != nil || resp.Status != ocsp.Good {
		t.Errorf("by GET: %+v, %v", resp, err)
	}

	if _, err := p.Revoke(serialHex(card.SerialNumber), ReasonKeyCompromise); err != nil {
		t.Fatal(err)
	}
	resp, err = ocsp.ParseResponseForCert(askOCSP(t, base, req), card, issuing.Certificate)
	if err != nil || resp.Status != ocsp.Revoked || resp.RevocationReason != ocsp.KeyCompromise {
		t.Errorf("a certificate revoked: %+v, %v", resp, err)
	}

	// A serial never issued is unknown, never good.
	parsed, err := ocsp.ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	parsed.SerialNumber = big.NewInt(12345)
	forged, err := parsed.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := ocsp.ParseResponse(askOCSP(t, base, forged), issuing.Certificate); err != nil || resp.Status != ocsp.Unknown {
		t.Errorf("a serial never issued: %+v, %v", resp, err)
	}
}

// Another PKI's issuer is not this one's to answer for, and a request that is
// none is malformed.
func TestOCSPRefused(t *testing.T) {
	base := server(t, newPKI(t, ProfilePIV))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other := newPKI(t, ProfilePIV)
	otherCard := issueCard(t, other, piv.SlotAuthentication, key.Public(), testHolder(t))
	otherReq, err := ocsp.CreateRequest(otherCard, authority(t, other, other.config.IssuingCA).Certificate, nil)
	if err != nil {
		t.Fatal(err)
	}
	var re ocsp.ResponseError
	if _, err := ocsp.ParseResponse(askOCSP(t, base, otherReq), nil); !errors.As(err, &re) || re.Status != ocsp.Unauthorized {
		t.Errorf("another PKI's certificate: %v", err)
	}
	if _, err := ocsp.ParseResponse(askOCSP(t, base, []byte("not a request")), nil); !errors.As(err, &re) || re.Status != ocsp.Malformed {
		t.Errorf("a malformed request: %v", err)
	}
}

// The CRLs and bundles are served with their types, and nothing else.
func TestServeFiles(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	base := server(t, p)
	for path, want := range map[string]string{
		"/" + p.config.IssuingCA + ".crl": "application/pkix-crl",
		"/root.p7c":                       "application/pkcs7-mime",
		"/root-issued.p7c":                "application/pkcs7-mime",
		"/pki.json":                       "",
		"/../pki.json":                    "",
		"/issued":                         "",
	} {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		switch {
		case want == "" && resp.StatusCode != http.StatusNotFound:
			t.Errorf("%s: %s, not 404", path, resp.Status)
		case want != "" && (resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != want):
			t.Errorf("%s: %s, %q", path, resp.Status, resp.Header.Get("Content-Type"))
		}
	}
}

// A new OCSP responder answers for its CA from then on.
func TestNewOCSPResponder(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	first := p.config.OCSPResponders[p.config.IssuingCA]
	p.Now = func() time.Time { return time.Now().AddDate(0, 0, 1) }
	a, err := p.NewOCSPResponder(p.config.IssuingCA)
	if err != nil {
		t.Fatal(err)
	}
	if a.Name == first || p.config.OCSPResponders[p.config.IssuingCA] != a.Name {
		t.Errorf("responders %q then %q, configured %q", first, a.Name, p.config.OCSPResponders[p.config.IssuingCA])
	}
	again, err := Open(p.Dir(), passphrase)
	if err != nil {
		t.Fatal(err)
	}
	if again.config.OCSPResponders[p.config.IssuingCA] != a.Name {
		t.Error("pki.json does not name the new responder")
	}
	if _, err := p.NewOCSPResponder(p.config.ContentSigning); err == nil {
		t.Error("a responder for the content signing key")
	}
}
