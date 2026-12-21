package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTrustedProxies(t *testing.T) {
	tp, err := ParseTrustedProxies([]string{"10.0.0.0/8", "192.168.1.5"})
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}

	// Untrusted direct client: ignore spoofed X-Forwarded-For and X-Forwarded-Proto.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/oidc/login", nil)
	req.RemoteAddr = "203.0.113.50:43210"
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	req.Header.Set("X-Forwarded-Proto", "https")

	if got := tp.ClientIP(req); got != "203.0.113.50" {
		t.Fatalf("untrusted ClientIP = %q, want 203.0.113.50", got)
	}
	if tp.IsRequestSecure(req) {
		t.Fatal("expected untrusted X-Forwarded-Proto to be ignored")
	}

	// Trusted proxy: use rightmost untrusted hop and honor X-Forwarded-Proto.
	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/oidc/login", nil)
	req2.RemoteAddr = "10.1.2.3:50000"
	req2.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.99, 10.0.0.1")
	req2.Header.Set("X-Forwarded-Proto", "https")

	if got := tp.ClientIP(req2); got != "203.0.113.99" {
		t.Fatalf("trusted ClientIP = %q, want 203.0.113.99", got)
	}
	if !tp.IsRequestSecure(req2) {
		t.Fatal("expected trusted X-Forwarded-Proto: https to be honored")
	}

	// Loopback is always trusted even when TrustedProxies is nil.
	var nilTP *TrustedProxies
	req3 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/oidc/login", nil)
	req3.RemoteAddr = "127.0.0.1:12345"
	req3.Header.Set("X-Forwarded-Proto", "https")
	if !nilTP.IsRequestSecure(req3) {
		t.Fatal("expected loopback X-Forwarded-Proto: https to be trusted")
	}
}

func TestRateLimitMiddleware(t *testing.T) {
	lim := NewIPRateLimiter(time.Minute, 2)
	h := RateLimitMiddleware(lim, nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := range 2 {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/auth/webauthn/login/begin", nil)
		req.RemoteAddr = "198.51.100.10:1234"
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d status = %d, want 200", i+1, rec.Code)
		}
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/auth/webauthn/login/begin", nil)
	req.RemoteAddr = "198.51.100.10:1234"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd request status = %d, want 429", rec.Code)
	}

	// Different IP should still be allowed.
	recOther := httptest.NewRecorder()
	reqOther := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/auth/webauthn/login/begin", nil)
	reqOther.RemoteAddr = "198.51.100.11:1234"
	h.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusOK {
		t.Fatalf("other IP status = %d, want 200", recOther.Code)
	}
}
