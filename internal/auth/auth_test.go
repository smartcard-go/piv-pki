package auth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

func TestPasswordSessionsTokensAndMTLS(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	// Create a dummy client cert for mTLS tests.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "Admin PIV 9A"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}, &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "Admin PIV 9A"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Raw)
	fp := strings.ToUpper(hex.EncodeToString(sum[:]))

	mgr := auth.New(sqlcgen.New(sqldb), auth.Options{
		MTLSAllowedHex: []string{fp},
		MTLSHeader:     "X-Client-Cert-SHA256",
	})

	// 1. Admin password setup is atomic (second call returns ErrAlreadyConfigured).
	if configured, err := mgr.IsConfigured(ctx); err != nil || configured {
		t.Fatalf("expected unconfigured initially, got configured=%v err=%v", configured, err)
	}
	if err := mgr.SetPasswordIfUnconfigured(ctx, "short"); err == nil {
		t.Fatal("expected error for short password")
	}
	if err := mgr.SetPasswordIfUnconfigured(ctx, "correct-horse-battery"); err != nil {
		t.Fatalf("SetPasswordIfUnconfigured: %v", err)
	}
	if err := mgr.SetPasswordIfUnconfigured(ctx, "another-password"); !errors.Is(err, auth.ErrAlreadyConfigured) {
		t.Fatalf("expected ErrAlreadyConfigured, got %v", err)
	}
	if ok, err := mgr.VerifyPassword(ctx, "correct-horse-battery"); err != nil || !ok {
		t.Fatalf("VerifyPassword valid: ok=%v err=%v", ok, err)
	}
	if ok, err := mgr.VerifyPassword(ctx, "wrong-password"); err != nil || ok {
		t.Fatalf("VerifyPassword invalid: ok=%v err=%v", ok, err)
	}

	// 2. Session cookie authentication & logout.
	sessTok, err := mgr.CreateSession(ctx, "admin")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", http.NoBody)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sessTok})
	if subj, ok := mgr.Authenticate(ctx, req); !ok || subj != "admin" {
		t.Fatalf("session auth: subj=%q ok=%v", subj, ok)
	}
	if err := mgr.DeleteSession(ctx, sessTok); err != nil {
		t.Fatal(err)
	}
	if _, ok := mgr.Authenticate(ctx, req); ok {
		t.Fatal("deleted session should not authenticate")
	}

	// 3. Bearer API token authentication.
	_, secret, err := mgr.CreateAPIToken(ctx, "tok-1", "ci-bot", 7)
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	reqBearer := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", http.NoBody)
	reqBearer.Header.Set("Authorization", "Bearer "+secret)
	if subj, ok := mgr.Authenticate(ctx, reqBearer); !ok || !strings.HasPrefix(subj, "token:") {
		t.Fatalf("bearer auth: subj=%q ok=%v", subj, ok)
	}

	// 4. mTLS via direct TLS peer cert and via reverse-proxy header.
	reqPeer := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", http.NoBody)
	reqPeer.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	if subj, ok := mgr.Authenticate(ctx, reqPeer); !ok || !strings.HasPrefix(subj, "mtls:") {
		t.Fatalf("direct mTLS auth: subj=%q ok=%v", subj, ok)
	}

	reqHdr := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", http.NoBody)
	reqHdr.Header.Set("X-Client-Cert-SHA256", strings.ToLower(fp))
	if subj, ok := mgr.Authenticate(ctx, reqHdr); !ok || !strings.HasPrefix(subj, "mtls:") {
		t.Fatalf("header mTLS auth: subj=%q ok=%v", subj, ok)
	}

	// 5. Cookie header flags.
	hdr := auth.SessionCookieHeader("abc", true, 3600)
	if !strings.Contains(hdr, "HttpOnly") || !strings.Contains(hdr, "Secure") || !strings.Contains(hdr, "SameSite=Lax") {
		t.Fatalf("unexpected Set-Cookie header: %q", hdr)
	}
}
