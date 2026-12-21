package scep

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
)

func TestSCEPEndpoints(t *testing.T) {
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
	t.Cleanup(eng.Close)

	if _, _, _, err := eng.InitPKI(ctx, &ca.InitParams{
		Profile:      "piv-i",
		Organization: "SCEP Test Org",
		BaseURL:      "http://pki.example.test",
		Passphrase:   "test-passphrase-1234",
		Actor:        "test",
	}); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(eng, Options{ChallengePassword: "scep-secret-challenge", ValidityDays: 30})

	// 1. GetCACaps
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/scep?operation=GetCACaps", http.NoBody))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SHA-256") {
		t.Fatalf("GetCACaps = %d %q", rec.Code, rec.Body.String())
	}

	// 2. GetCACert
	recCert := httptest.NewRecorder()
	h.ServeHTTP(recCert, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/scep?operation=GetCACert", http.NoBody))
	if recCert.Code != http.StatusOK {
		t.Fatalf("GetCACert status = %d", recCert.Code)
	}
	if _, err := x509.ParseCertificate(recCert.Body.Bytes()); err != nil {
		t.Fatalf("GetCACert returned invalid DER: %v", err)
	}

	// 3. PKIOperation with valid challengePassword attribute
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: "router.home.arpa"},
		ExtraExtensions: []pkix.Extension{},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	// Verify missing challengePassword is rejected with 401.
	recNoChall := httptest.NewRecorder()
	h.ServeHTTP(recNoChall, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/scep?operation=PKIOperation", bytes.NewReader(csrDER)))
	if recNoChall.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without challengePassword, got %d", recNoChall.Code)
	}

	// Build a CSR with challengePassword attribute (OID 1.2.840.113549.1.9.7).
	csrWithChallenge := buildCSRWithChallenge(t, key, "router.home.arpa", "scep-secret-challenge")
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/scep?operation=PKIOperation", bytes.NewReader(csrWithChallenge)))
	if recOK.Code != http.StatusOK || recOK.Header().Get("Content-Type") != "application/x-pki-message" {
		t.Fatalf("PKIOperation = %d %q body=%s", recOK.Code, recOK.Header().Get("Content-Type"), recOK.Body.String())
	}
}

func buildCSRWithChallenge(t *testing.T, key *ecdsa.PrivateKey, cn, challenge string) []byte {
	t.Helper()
	// Use x509.CreateCertificateRequest with a custom attribute by re-signing the CertificationRequestInfo.
	baseDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Info struct {
			Version    int
			Subject    asn1.RawValue
			PublicKey  asn1.RawValue
			Attributes []csrAttr `asn1:"tag:0"`
		}
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}
	if _, err := asn1.Unmarshal(baseDER, &parsed); err != nil {
		t.Fatal(err)
	}
	valBytes, err := asn1.Marshal(challenge)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Info.Attributes = append(parsed.Info.Attributes, csrAttr{
		Type:   oidChallengePassword,
		Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: valBytes},
	})
	infoDER, err := asn1.Marshal(parsed.Info)
	if err != nil {
		t.Fatal(err)
	}
	// Sign infoDER with ECDSA-SHA384.
	digest := sha512.Sum384(infoDER)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	full := struct {
		Info   asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}{
		Info:   asn1.RawValue{FullBytes: infoDER},
		SigAlg: parsed.SigAlg,
		Sig:    asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	}
	der, err := asn1.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
