package public_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"golang.org/x/crypto/ocsp"

	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
	"github.com/smartcard-go/piv-pki/internal/public"
)

func TestPublicEndpointsCRLAIAAndOCSP(t *testing.T) {
	orig := pkcs8.Iterations
	pkcs8.Iterations = 1000
	t.Cleanup(func() { pkcs8.Iterations = orig })

	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	eng, err := ca.New(ctx, sqldb)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	_, auths, _, err := eng.InitPKI(ctx, &ca.InitParams{
		Profile:      "piv-i",
		Organization: "Public Test Lab",
		Country:      "SE",
		BaseURL:      "http://pki.example.test/pki",
		Passphrase:   "public-test-passphrase",
		Actor:        "test",
	})
	if err != nil {
		t.Fatal(err)
	}

	h := public.NewHandler(eng)

	// 1. Full CRL under base URL prefix (/pki/issuing.crl).
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/pki/issuing.crl", http.NoBody))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/pkix-crl" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("CRL response: code=%d ct=%q nosniff=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("X-Content-Type-Options"))
	}
	if _, err := x509.ParseRevocationList(rec.Body.Bytes()); err != nil {
		t.Fatalf("ParseRevocationList: %v", err)
	}

	// 2. AIA bundle (.pem, .cer, .p7c).
	for _, tc := range []struct {
		path string
		ct   string
	}{
		{"/pki/root.pem", "application/x-pem-file"},
		{"/pki/issuing.cer", "application/pkix-cert"},
		{"/pki/issuing.p7c", "application/pkcs7-mime"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, tc.path, http.NoBody))
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != tc.ct || rec.Body.Len() == 0 {
			t.Fatalf("GET %s: code=%d ct=%q len=%d", tc.path, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
		}
	}

	// 3. OCSP POST and GET for the content-signing certificate issued by issuing CA.
	var issCert, csCert *x509.Certificate
	for i := range auths {
		block, _ := pem.Decode([]byte(auths[i].CertPem))
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		switch auths[i].Name {
		case "issuing":
			issCert = c
		case "content-signing":
			csCert = c
		}
	}
	ocspReq, err := ocsp.CreateRequest(csCert, issCert, &ocsp.RequestOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}

	// POST /pki/ocsp
	recPost := httptest.NewRecorder()
	h.ServeHTTP(recPost, httptest.NewRequestWithContext(ctx, http.MethodPost, "/pki/ocsp", bytes.NewReader(ocspReq)))
	if recPost.Code != http.StatusOK || recPost.Header().Get("Content-Type") != "application/ocsp-response" {
		t.Fatalf("OCSP POST: code=%d ct=%q", recPost.Code, recPost.Header().Get("Content-Type"))
	}
	resp, err := ocsp.ParseResponseForCert(recPost.Body.Bytes(), csCert, issCert)
	if err != nil || resp.Status != ocsp.Good {
		t.Fatalf("OCSP POST parse: status=%v err=%v", resp, err)
	}

	// GET /pki/ocsp/<base64>
	encoded := url.PathEscape(base64.StdEncoding.EncodeToString(ocspReq))
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, httptest.NewRequestWithContext(ctx, http.MethodGet, "/pki/ocsp/"+encoded, http.NoBody))
	if recGet.Code != http.StatusOK {
		t.Fatalf("OCSP GET: code=%d", recGet.Code)
	}
	resp2, err := ocsp.ParseResponseForCert(recGet.Body.Bytes(), csCert, issCert)
	if err != nil || resp2.Status != ocsp.Good {
		t.Fatalf("OCSP GET parse: status=%v err=%v", resp2, err)
	}
}
