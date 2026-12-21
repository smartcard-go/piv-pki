package auth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

type mockOIDCProvider struct {
	srv          *httptest.Server
	key          *ecdsa.PrivateKey
	kid          string
	mu           sync.Mutex
	nextEmail    string
	nextVerified bool
	nextSub      string
	lastNonce    string
	lastChlg     string
}

func newMockOIDCProvider(t *testing.T) *mockOIDCProvider {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockOIDCProvider{
		key:          key,
		kid:          "test-key-1",
		nextEmail:    "alice@example.com",
		nextVerified: true,
		nextSub:      "user-123",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                m.srv.URL,
			"authorization_endpoint":                m.srv.URL + "/authorize",
			"token_endpoint":                        m.srv.URL + "/token",
			"jwks_uri":                              m.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"ES256"},
		}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		xb := make([]byte, 32)
		yb := make([]byte, 32)
		m.key.X.FillBytes(xb)
		m.key.Y.FillBytes(yb)
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "EC",
				"crv": "P-256",
				"use": "sig",
				"alg": "ES256",
				"kid": m.kid,
				"x":   base64.RawURLEncoding.EncodeToString(xb),
				"y":   base64.RawURLEncoding.EncodeToString(yb),
			}},
		}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		chlg := m.lastChlg
		nonce := m.lastNonce
		email := m.nextEmail
		verified := m.nextVerified
		sub := m.nextSub
		m.mu.Unlock()

		verifier := r.FormValue("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		gotChlg := base64.RawURLEncoding.EncodeToString(sum[:])
		if chlg != "" && gotChlg != chlg {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}

		now := time.Now().Unix()
		idToken, err := m.signJWT(map[string]any{
			"iss":            m.srv.URL,
			"sub":            sub,
			"aud":            "piv-pki-client",
			"exp":            now + 300,
			"iat":            now,
			"nonce":          nonce,
			"email":          email,
			"email_verified": verified,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock-access-token",
			"token_type":   "Bearer",
			"id_token":     idToken,
		}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockOIDCProvider) signJWT(claims map[string]any) (string, error) {
	hdrJSON, err := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": m.kid})
	if err != nil {
		return "", err
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	hash := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, m.key, hash[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func newTestAuthManager(t *testing.T) *auth.Manager {
	t.Helper()
	sqldb, err := db.Open(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })
	return auth.New(sqlcgen.New(sqldb), auth.Options{})
}

func TestOIDCLoginFlow(t *testing.T) {
	idp := newMockOIDCProvider(t)
	mgr := newTestAuthManager(t)

	var auditedSubject, auditedRole string
	h, err := auth.NewOIDCHandler(t.Context(), mgr, &auth.OIDCConfig{
		IssuerURL:    idp.srv.URL,
		ClientID:     "piv-pki-client",
		ClientSecret: "piv-pki-secret",
		AllowEmails:  []string{"Alice@Example.com"},
		DisplayName:  "Authelia",
		HTTPClient:   idp.srv.Client(),
		OnLogin: func(_ context.Context, subject, role string) {
			auditedSubject = subject
			auditedRole = role
		},
	})
	if err != nil {
		t.Fatalf("NewOIDCHandler: %v", err)
	}
	if h.DisplayName() != "Authelia" {
		t.Fatalf("DisplayName = %q, want Authelia", h.DisplayName())
	}
	_ = auditedRole

	// Step 1: start login
	loginReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://pki.example.com/auth/oidc/login", nil)
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusFound {
		t.Fatalf("login status = %d, want 302", loginRec.Code)
	}
	loc, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		t.Fatalf("missing PKCE S256 challenge in auth URL: %s", loc)
	}
	idp.mu.Lock()
	idp.lastNonce = q.Get("nonce")
	idp.lastChlg = q.Get("code_challenge")
	idp.mu.Unlock()

	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected oidc tx cookie")
	}

	// Step 2: callback with valid state and code
	cbURL := "https://pki.example.com/auth/oidc/callback?code=test-code&state=" + url.QueryEscape(q.Get("state"))
	cbReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cbURL, nil)
	for _, c := range cookies {
		cbReq.AddCookie(c)
	}
	cbRec := httptest.NewRecorder()
	h.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusFound {
		t.Fatalf("callback status = %d, want 302", cbRec.Code)
	}
	if got := cbRec.Header().Get("Location"); got != "/" {
		t.Fatalf("callback redirect = %q, want /", got)
	}
	if auditedSubject != "oidc:alice@example.com" {
		t.Fatalf("auditedSubject = %q, want oidc:alice@example.com", auditedSubject)
	}

	// Verify session cookie authenticates against Manager.
	var sessCookie *http.Cookie
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || sessCookie.Value == "" {
		t.Fatal("expected session cookie after OIDC callback")
	}
	authReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://pki.example.com/", nil)
	authReq.AddCookie(sessCookie)
	subj, ok := mgr.Authenticate(t.Context(), authReq)
	if !ok || subj != "oidc:alice@example.com" {
		t.Fatalf("Authenticate = (%q, %v), want (oidc:alice@example.com, true)", subj, ok)
	}
}

func TestOIDCDisallowedEmailAndBadState(t *testing.T) {
	idp := newMockOIDCProvider(t)
	mgr := newTestAuthManager(t)

	h, err := auth.NewOIDCHandler(t.Context(), mgr, &auth.OIDCConfig{
		IssuerURL:   idp.srv.URL,
		ClientID:    "piv-pki-client",
		AllowEmails: []string{"alice@example.com"},
		HTTPClient:  idp.srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Disallowed email
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://pki.example.com/auth/oidc/login", nil))
	loc, _ := url.Parse(loginRec.Header().Get("Location"))
	idp.mu.Lock()
	idp.lastNonce = loc.Query().Get("nonce")
	idp.lastChlg = loc.Query().Get("code_challenge")
	idp.nextEmail = "bob@example.com"
	idp.mu.Unlock()

	cbReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://pki.example.com/auth/oidc/callback?code=abc&state="+url.QueryEscape(loc.Query().Get("state")), nil)
	for _, c := range loginRec.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	cbRec := httptest.NewRecorder()
	h.ServeHTTP(cbRec, cbReq)
	if got := cbRec.Header().Get("Location"); !strings.HasPrefix(got, "/?oidc_error=") {
		t.Fatalf("disallowed email redirect = %q, want /?oidc_error=...", got)
	}
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == auth.SessionCookieName && c.Value != "" {
			t.Fatal("disallowed email must not receive a session cookie")
		}
	}

	// Bad state
	loginRec2 := httptest.NewRecorder()
	h.ServeHTTP(loginRec2, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://pki.example.com/auth/oidc/login", nil))
	cbReq2 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://pki.example.com/auth/oidc/callback?code=abc&state=wrong-state", nil)
	for _, c := range loginRec2.Result().Cookies() {
		cbReq2.AddCookie(c)
	}
	cbRec2 := httptest.NewRecorder()
	h.ServeHTTP(cbRec2, cbReq2)
	if got := cbRec2.Header().Get("Location"); !strings.Contains(got, "oidc_error=") {
		t.Fatalf("bad state redirect = %q, want oidc_error", got)
	}
}

func TestOIDCBearerVerificationAndCLIConfig(t *testing.T) {
	idp := newMockOIDCProvider(t)
	mgr := newTestAuthManager(t)

	h, err := auth.NewOIDCHandler(t.Context(), mgr, &auth.OIDCConfig{
		IssuerURL:   idp.srv.URL,
		ClientID:    "piv-pki-client",
		AllowEmails: []string{"alice@example.com"},
		HTTPClient:  idp.srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetBearerVerifier(h.VerifyBearerToken)

	// 1. CLI discovery endpoint returns issuer + client_id.
	cfgRec := httptest.NewRecorder()
	h.ServeHTTP(cfgRec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://pki.example.com/auth/oidc/cli-config", nil))
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("cli-config status = %d, want 200", cfgRec.Code)
	}
	var cliCfg map[string]string
	if err := json.NewDecoder(cfgRec.Body).Decode(&cliCfg); err != nil {
		t.Fatal(err)
	}
	if cliCfg["issuer"] != idp.srv.URL || cliCfg["client_id"] != "piv-pki-client" {
		t.Fatalf("unexpected cli-config: %+v", cliCfg)
	}

	// 2. Allowed OIDC JWT authenticates via Authorization: Bearer.
	now := time.Now().Unix()
	goodJWT, err := idp.signJWT(map[string]any{
		"iss":            idp.srv.URL,
		"sub":            "user-1",
		"aud":            "piv-pki-client",
		"exp":            now + 300,
		"iat":            now,
		"email":          "alice@example.com",
		"email_verified": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://pki.example.com/", nil)
	req.Header.Set("Authorization", "Bearer "+goodJWT)
	subj, role, ok := mgr.AuthenticateWithRole(t.Context(), req)
	if !ok || subj != "oidc:alice@example.com" || role != auth.RoleAdmin {
		t.Fatalf("AuthenticateWithRole = (%q, %q, %v), want (oidc:alice@example.com, admin, true)", subj, role, ok)
	}

	// 3. Disallowed email JWT is rejected.
	badJWT, err := idp.signJWT(map[string]any{
		"iss":            idp.srv.URL,
		"sub":            "user-2",
		"aud":            "piv-pki-client",
		"exp":            now + 300,
		"iat":            now,
		"email":          "mallory@example.com",
		"email_verified": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	reqBad := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://pki.example.com/", nil)
	reqBad.Header.Set("Authorization", "Bearer "+badJWT)
	if _, _, ok := mgr.AuthenticateWithRole(t.Context(), reqBad); ok {
		t.Fatal("expected disallowed email OIDC JWT to be rejected")
	}
}
