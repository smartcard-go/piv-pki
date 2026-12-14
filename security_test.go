package pki

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/ocsp"
)

func TestVerifyRejectsRevokedContentSignerAndIssuingCA(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	ec := enroll(t, p, portrait(48, 60))

	// Sanity check: enrolled card verifies cleanly before revocations.
	v, err := p.Verify(t.Context(), ec.card, pin)
	if err != nil {
		t.Fatal(err)
	}
	if v.Failed() {
		t.Fatalf("fresh card failed verify: %+v", v.Checks)
	}

	// Revoke the content-signing certificate and confirm Verify fails CHUID and biometric checks.
	rs, err := p.Records()
	if err != nil {
		t.Fatal(err)
	}
	var csSerial, issuingSerial string
	for _, r := range rs {
		switch r.Kind {
		case RoleContentSigning.String():
			csSerial = r.Serial
		case RoleIssuing.String():
			issuingSerial = r.Serial
		}
	}
	if csSerial == "" || issuingSerial == "" {
		t.Fatalf("missing authority records: cs=%q issuing=%q", csSerial, issuingSerial)
	}

	if _, err := p.Revoke(csSerial, ReasonKeyCompromise); err != nil {
		t.Fatal(err)
	}
	v, err = p.Verify(t.Context(), ec.card, pin)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Failed() {
		t.Fatal("Verify passed after content signer was revoked")
	}
	foundCSFail := false
	for _, c := range v.Checks {
		if c.Name == "chuid signature" && c.Status == CheckFail {
			foundCSFail = true
		}
	}
	if !foundCSFail {
		t.Errorf("expected chuid signature CheckFail after content signer revocation, got %+v", v.Checks)
	}

	// Revoke the issuing CA and confirm slot chain checks fail.
	if _, err := p.Revoke(issuingSerial, ReasonCACompromise); err != nil {
		t.Fatal(err)
	}
	v, err = p.Verify(t.Context(), ec.card, nil)
	if err != nil {
		t.Fatal(err)
	}
	foundChainFail := false
	for _, c := range v.Checks {
		if c.Name == "9A chain" && c.Status == CheckFail {
			foundChainFail = true
		}
	}
	if !foundChainFail {
		t.Errorf("expected 9A chain CheckFail after issuing CA revocation, got %+v", v.Checks)
	}
}

func TestOCSPGiantSerialAndOversizedGET(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	h, err := p.Handler()
	if err != nil {
		t.Fatal(err)
	}
	as, err := p.Authorities()
	if err != nil {
		t.Fatal(err)
	}
	var issuing *Authority
	for _, a := range as {
		if a.Role == RoleIssuing {
			issuing = a
			break
		}
	}
	if issuing == nil {
		t.Fatal("no issuing CA found")
	}

	// Oversized GET path must return MalformedRequest.
	huge := strings.Repeat("A", 16<<10)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/piv/ocsp/"+huge, nil))
	if !bytes.Equal(rec.Body.Bytes(), ocsp.MalformedRequestErrorResponse) {
		t.Errorf("oversized GET response = %x, want MalformedRequestErrorResponse", rec.Body.Bytes())
	}

	// A valid OCSP request with a 2048-bit serial number must return Unknown,
	// not InternalError from an ENAMETOOLONG filesystem lookup.
	giantSerial := new(big.Int).Lsh(big.NewInt(1), 2000)
	fakeLeaf := &x509.Certificate{SerialNumber: giantSerial}
	ocspReq, err := ocsp.CreateRequest(fakeLeaf, issuing.Certificate, &ocsp.RequestOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/piv/ocsp", bytes.NewReader(ocspReq)))
	resp, err := ocsp.ParseResponse(rec.Body.Bytes(), issuing.Certificate)
	if err != nil {
		t.Fatalf("ParseResponse for giant serial: %v", err)
	}
	if resp.Status != ocsp.Unknown {
		t.Errorf("giant serial OCSP status = %d, want Unknown (%d)", resp.Status, ocsp.Unknown)
	}

	// GET with the same request also returns Unknown.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/piv/ocsp/"+base64.StdEncoding.EncodeToString(ocspReq), nil))
	resp, err = ocsp.ParseResponse(rec.Body.Bytes(), issuing.Certificate)
	if err != nil || resp.Status != ocsp.Unknown {
		t.Errorf("GET giant serial OCSP = (%v, %v), want Unknown", resp, err)
	}
}

func TestJournalRejectsInvalidUUID(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	for _, bad := range []string{"", "../pki", "../../etc/passwd", "not-a-uuid"} {
		if _, err := p.Journal(bad); err == nil {
			t.Errorf("Journal(%q) unexpectedly succeeded", bad)
		}
	}
}
