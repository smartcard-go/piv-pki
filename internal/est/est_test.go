package est_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/smartcard-go/cms"

	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/est"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
)

func TestESTCACertsAndSimpleEnroll(t *testing.T) {
	orig := pkcs8.Iterations
	pkcs8.Iterations = 1000
	t.Cleanup(func() { pkcs8.Iterations = orig })

	ctx := t.Context()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	eng, err := ca.New(ctx, sqldb)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)

	if _, _, _, err := eng.InitPKI(ctx, &ca.InitParams{
		Profile:      "piv-i",
		Organization: "EST Test Lab",
		Country:      "SE",
		Passphrase:   "est-test-passphrase",
		Actor:        "admin",
	}); err != nil {
		t.Fatal(err)
	}

	authMgr := auth.New(eng.Queries(), auth.Options{})
	_, tok, err := authMgr.CreateAPIToken(ctx, "est-tok-1", "est-client", 30)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewTLSServer(est.NewHandler(eng, authMgr, est.Options{ValidityDays: 30}))
	defer srv.Close()
	hc := srv.Client()

	// 1. GET /.well-known/est/cacerts returns base64 PKCS#7 CA bundle.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/.well-known/est/cacerts", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cacerts status %d: %s", resp.StatusCode, string(body))
	}
	p7DER, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(body), "\n", ""))
	if err != nil {
		t.Fatalf("decode cacerts base64: %v", err)
	}
	sd, err := cms.Parse(p7DER)
	if err != nil || len(sd.Certificates) < 2 {
		t.Fatalf("parse cacerts PKCS#7: err=%v", err)
	}

	// Build CSR.
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "router.home.arpa"},
		DNSNames: []string{"router.home.arpa"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrB64 := base64.StdEncoding.EncodeToString(csrDER)

	// 2. Unauthenticated simpleenroll must return 401.
	reqUnauth, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/.well-known/est/simpleenroll", bytes.NewBufferString(csrB64))
	respUnauth, err := hc.Do(reqUnauth)
	if err != nil {
		t.Fatal(err)
	}
	_ = respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated EST enroll, got %d", respUnauth.StatusCode)
	}

	// 3. Authenticated simpleenroll via HTTP Basic (token as password) succeeds.
	reqEnroll, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/.well-known/est/simpleenroll", bytes.NewBufferString(csrB64))
	reqEnroll.SetBasicAuth("est", tok)
	reqEnroll.Header.Set("Content-Type", "application/pkcs10")
	respEnroll, err := hc.Do(reqEnroll)
	if err != nil {
		t.Fatal(err)
	}
	enrollBody, _ := io.ReadAll(respEnroll.Body)
	_ = respEnroll.Body.Close()
	if respEnroll.StatusCode != http.StatusOK {
		t.Fatalf("simpleenroll status %d: %s", respEnroll.StatusCode, string(enrollBody))
	}
	leafP7, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(enrollBody), "\n", ""))
	if err != nil {
		t.Fatalf("decode simpleenroll base64: %v", err)
	}
	issuedSD, err := cms.Parse(leafP7)
	if err != nil || len(issuedSD.Certificates) != 1 {
		t.Fatalf("parse issued cert PKCS#7: err=%v", err)
	}
	if issuedSD.Certificates[0].Subject.CommonName != "router.home.arpa" {
		t.Fatalf("expected CN router.home.arpa, got %q", issuedSD.Certificates[0].Subject.CommonName)
	}
}
