package public

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

type countingOCSPSource struct {
	Source

	calls atomic.Int32
}

func (c *countingOCSPSource) AnswerOCSP(_ context.Context, _ []byte) ([]byte, error) {
	c.calls.Add(1)
	return []byte("signed-ocsp-bytes"), nil
}

func (c *countingOCSPSource) LatestCRL(ctx context.Context, issuerName string, delta bool) (sqlcgen.Crl, error) {
	return c.Source.LatestCRL(ctx, issuerName, delta)
}

func TestPublicSecurityHeadersETagQRAllowlistMinimalAndOCSPCache(t *testing.T) {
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
		Organization: "Test Public Hardening Org",
		BaseURL:      "http://pki.example.test",
		Passphrase:   "test-passphrase-1234",
		Actor:        "test",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.InitSSHCA(ctx, "user", "ed25519", "test"); err != nil {
		t.Fatal(err)
	}

	// 1. Default mode: security headers, ETag/304, and strict /qr allowlist
	h := NewHandler(eng)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/root.cer", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /root.cer = %d, want 200", rec.Code)
	}
	if rec.Header().Get("Content-Security-Policy") != "default-src 'none'" ||
		rec.Header().Get("X-Frame-Options") != "DENY" ||
		rec.Header().Get("Referrer-Policy") != "no-referrer" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing expected security headers: %v", rec.Header())
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("expected ETag on /root.cer")
	}
	req304 := httptest.NewRequestWithContext(ctx, http.MethodGet, "/root.cer", nil)
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("conditional GET /root.cer = %d, want 304", rec304.Code)
	}

	// Arbitrary QR path must be rejected (404), valid CA artifact must succeed (200 image/png).
	recBadQR := httptest.NewRecorder()
	h.ServeHTTP(recBadQR, httptest.NewRequestWithContext(ctx, http.MethodGet, "/qr/evil-redirect", nil))
	if recBadQR.Code != http.StatusNotFound {
		t.Fatalf("GET /qr/evil-redirect = %d, want 404", recBadQR.Code)
	}
	recGoodQR := httptest.NewRecorder()
	h.ServeHTTP(recGoodQR, httptest.NewRequestWithContext(ctx, http.MethodGet, "/qr/root.mobileconfig", nil))
	if recGoodQR.Code != http.StatusOK || recGoodQR.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("GET /qr/root.mobileconfig = (%d, %q), want (200, image/png)", recGoodQR.Code, recGoodQR.Header().Get("Content-Type"))
	}

	// 2. Minimal mode: blocks /qr/*, /ssh/*, and .mobileconfig, allows CRL/AIA/CA certs.
	hMin := NewHandlerWithOptions(eng, Options{Minimal: true})
	for _, blocked := range []string{"/qr/root.mobileconfig", "/root.mobileconfig", "/ssh/user-ca.pub", "/ssh/revoked_keys"} {
		r := httptest.NewRecorder()
		hMin.ServeHTTP(r, httptest.NewRequestWithContext(ctx, http.MethodGet, blocked, nil))
		if r.Code != http.StatusNotFound {
			t.Fatalf("Minimal mode GET %s = %d, want 404", blocked, r.Code)
		}
	}
	rOK := httptest.NewRecorder()
	hMin.ServeHTTP(rOK, httptest.NewRequestWithContext(ctx, http.MethodGet, "/root.cer", nil))
	if rOK.Code != http.StatusOK {
		t.Fatalf("Minimal mode GET /root.cer = %d, want 200", rOK.Code)
	}

	// 3. OCSP response cache deduplicates identical requests.
	counting := &countingOCSPSource{Source: eng}
	hOCSP := NewHandlerWithOptions(counting, Options{Minimal: true})
	for range 2 {
		r := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/ocsp", bytes.NewReader([]byte("dummy-ocsp-der")))
		hOCSP.ServeHTTP(r, req)
		if r.Code != http.StatusOK {
			t.Fatalf("POST /ocsp = %d, want 200", r.Code)
		}
	}
	if got := counting.calls.Load(); got != 1 {
		t.Fatalf("AnswerOCSP called %d times for 2 identical requests, want 1 (cached)", got)
	}
	// InvalidateOCSPCache must force immediate refresh on next request.
	hOCSP.InvalidateOCSPCache()
	rAfter := httptest.NewRecorder()
	hOCSP.ServeHTTP(rAfter, httptest.NewRequestWithContext(ctx, http.MethodPost, "/ocsp", bytes.NewReader([]byte("dummy-ocsp-der"))))
	if got := counting.calls.Load(); got != 2 {
		t.Fatalf("AnswerOCSP called %d times after InvalidateOCSPCache, want 2", got)
	}

	// 4. /readyz reports 503 when ReadyCheck fails and 200 when nil/passing.
	hNotReady := NewHandlerWithOptions(eng, Options{
		Minimal:    true,
		ReadyCheck: func(context.Context) error { return context.DeadlineExceeded },
	})
	r503 := httptest.NewRecorder()
	hNotReady.ServeHTTP(r503, httptest.NewRequestWithContext(ctx, http.MethodGet, "/readyz", nil))
	if r503.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz (failing check) = %d, want 503", r503.Code)
	}
	r200 := httptest.NewRecorder()
	hMin.ServeHTTP(r200, httptest.NewRequestWithContext(ctx, http.MethodGet, "/readyz", nil))
	if r200.Code != http.StatusOK {
		t.Fatalf("GET /readyz (healthy) = %d, want 200", r200.Code)
	}
}
