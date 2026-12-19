package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	oidcTxCookieName = "pivpki_oidc_tx"
	oidcTxTTL        = 10 * time.Minute
	oidcMaxPending   = 1024
)

// OIDCConfig configures OpenID Connect browser login.
type OIDCConfig struct {
	IssuerURL    string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	AllowEmails  []string
	DisplayName  string
	HTTPClient   *http.Client
	OnLogin      func(ctx context.Context, subject string)
}

type oidcTx struct {
	state       string
	nonce       string
	verifier    string
	redirectURL string
	expiresAt   time.Time
}

// OIDCHandler serves /auth/oidc/login and /auth/oidc/callback using
// Authorization Code Flow with PKCE (S256) and OIDC ID token verification.
type OIDCHandler struct {
	auth        Authenticator
	endpoint    oauth2.Endpoint
	clientID    string
	clientSec   string
	redirectURL string
	displayName string
	verifier    *oidc.IDTokenVerifier
	allowed     map[string]bool
	httpClient  *http.Client
	onLogin     func(ctx context.Context, subject string)
	mux         *http.ServeMux

	mu  sync.Mutex
	txs map[string]oidcTx
}

// NewOIDCHandler performs OIDC discovery against cfg.IssuerURL and builds an
// HTTP handler for /auth/oidc/login and /auth/oidc/callback.
func NewOIDCHandler(ctx context.Context, authMgr Authenticator, cfg OIDCConfig) (*OIDCHandler, error) {
	issuer := strings.TrimSpace(cfg.IssuerURL)
	clientID := strings.TrimSpace(cfg.ClientID)
	if issuer == "" {
		return nil, errors.New("oidc issuer URL is required")
	}
	if clientID == "" {
		return nil, errors.New("oidc client ID is required")
	}
	if cfg.HTTPClient != nil {
		ctx = oidc.ClientContext(ctx, cfg.HTTPClient)
	}
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery (%s): %w", issuer, err)
	}
	allowed := make(map[string]bool, len(cfg.AllowEmails))
	for _, e := range cfg.AllowEmails {
		if norm := strings.ToLower(strings.TrimSpace(e)); norm != "" {
			allowed[norm] = true
		}
	}
	display := strings.TrimSpace(cfg.DisplayName)
	if display == "" {
		display = "Single Sign-On (OIDC)"
	}

	h := &OIDCHandler{
		auth:        authMgr,
		endpoint:    provider.Endpoint(),
		clientID:    clientID,
		clientSec:   cfg.ClientSecret,
		redirectURL: strings.TrimSpace(cfg.RedirectURL),
		displayName: display,
		verifier:    provider.Verifier(&oidc.Config{ClientID: clientID}),
		allowed:     allowed,
		httpClient:  cfg.HTTPClient,
		onLogin:     cfg.OnLogin,
		mux:         http.NewServeMux(),
		txs:         make(map[string]oidcTx),
	}
	h.mux.HandleFunc("GET /auth/oidc/login", h.handleLogin)
	h.mux.HandleFunc("GET /auth/oidc/callback", h.handleCallback)
	return h, nil
}

// DisplayName returns the configured label for the OIDC login button.
func (h *OIDCHandler) DisplayName() string {
	return h.displayName
}

// ServeHTTP dispatches /auth/oidc/* requests.
func (h *OIDCHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *OIDCHandler) oauth2Config(redirectURL string) oauth2.Config {
	return oauth2.Config{
		ClientID:     h.clientID,
		ClientSecret: h.clientSec,
		Endpoint:     h.endpoint,
		RedirectURL:  redirectURL,
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
	}
}

func (h *OIDCHandler) handleLogin(w http.ResponseWriter, r *http.Request) {
	txID, err := randomToken(24)
	if err != nil {
		redirectOIDCError(w, r, "failed to generate login state")
		return
	}
	state, err := randomToken(24)
	if err != nil {
		redirectOIDCError(w, r, "failed to generate login state")
		return
	}
	nonce, err := randomToken(24)
	if err != nil {
		redirectOIDCError(w, r, "failed to generate login nonce")
		return
	}
	verifier := oauth2.GenerateVerifier()
	redirectURL := h.resolvedRedirectURL(r)

	h.storeTx(txID, oidcTx{
		state:       state,
		nonce:       nonce,
		verifier:    verifier,
		redirectURL: redirectURL,
		expiresAt:   time.Now().Add(oidcTxTTL),
	})

	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is true on TLS and X-Forwarded-Proto: https; HTTP allowed on loopback
		Name:     oidcTxCookieName,
		Value:    txID,
		Path:     "/auth/oidc",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isRequestSecure(r),
		MaxAge:   int(oidcTxTTL.Seconds()),
	})

	oauthCfg := h.oauth2Config(redirectURL)
	authURL := oauthCfg.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce))
	http.Redirect(w, r, authURL, http.StatusFound) //nolint:gosec // authURL is built from the configured OIDC provider discovery endpoint
}

func (h *OIDCHandler) handleCallback(w http.ResponseWriter, r *http.Request) {
	secure := isRequestSecure(r)
	clearOIDCTxCookie(w, secure)

	if errParam := r.URL.Query().Get("error"); errParam != "" {
		desc := r.URL.Query().Get("error_description")
		if desc == "" {
			desc = errParam
		}
		redirectOIDCError(w, r, desc)
		return
	}

	tx, ok := h.consumeTx(r)
	if !ok {
		redirectOIDCError(w, r, "login session expired or invalid; please try again")
		return
	}
	state := r.URL.Query().Get("state")
	if subtle.ConstantTimeCompare([]byte(state), []byte(tx.state)) != 1 {
		redirectOIDCError(w, r, "invalid OIDC state parameter")
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		redirectOIDCError(w, r, "missing OIDC authorization code")
		return
	}

	ctx := r.Context()
	if h.httpClient != nil {
		ctx = oidc.ClientContext(ctx, h.httpClient)
	}
	oauthCfg := h.oauth2Config(tx.redirectURL)
	tok, err := oauthCfg.Exchange(ctx, code, oauth2.VerifierOption(tx.verifier))
	if err != nil {
		redirectOIDCError(w, r, "OIDC token exchange failed")
		return
	}
	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		redirectOIDCError(w, r, "OIDC provider did not return an id_token")
		return
	}
	idToken, err := h.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		redirectOIDCError(w, r, "OIDC ID token verification failed")
		return
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(tx.nonce)) != 1 {
		redirectOIDCError(w, r, "OIDC nonce mismatch")
		return
	}

	identity, err := h.resolveIdentity(idToken)
	if err != nil {
		redirectOIDCError(w, r, err.Error())
		return
	}

	subject := "oidc:" + identity
	sessionTok, err := h.auth.CreateSession(r.Context(), subject)
	if err != nil {
		redirectOIDCError(w, r, "failed to create session")
		return
	}
	w.Header().Add("Set-Cookie", SessionCookieHeader(sessionTok, secure, int(sessionTTL.Seconds())))
	if h.onLogin != nil {
		h.onLogin(r.Context(), subject)
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

func (h *OIDCHandler) resolveIdentity(idToken *oidc.IDToken) (string, error) {
	var claims struct {
		Email             string `json:"email"`
		EmailVerified     *bool  `json:"email_verified"`
		PreferredUsername string `json:"preferred_username"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return "", errors.New("failed to parse OIDC claims")
	}

	email := strings.TrimSpace(claims.Email)
	emailTrusted := email != "" && (claims.EmailVerified == nil || *claims.EmailVerified)
	sub := strings.TrimSpace(idToken.Subject)

	if len(h.allowed) > 0 {
		allowed := (emailTrusted && h.allowed[strings.ToLower(email)]) ||
			(sub != "" && h.allowed[strings.ToLower(sub)])
		if !allowed {
			return "", errors.New("account is not authorized for piv-pki admin access")
		}
	}

	switch {
	case emailTrusted:
		return email, nil
	case strings.TrimSpace(claims.PreferredUsername) != "":
		return strings.TrimSpace(claims.PreferredUsername), nil
	case sub != "":
		return sub, nil
	default:
		return "", errors.New("OIDC token missing subject claim")
	}
}

func (h *OIDCHandler) storeTx(id string, tx oidcTx) {
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.txs) >= oidcMaxPending {
		for k, v := range h.txs {
			if now.After(v.expiresAt) {
				delete(h.txs, k)
			}
		}
	}
	h.txs[id] = tx
}

func (h *OIDCHandler) consumeTx(r *http.Request) (oidcTx, bool) {
	c, err := r.Cookie(oidcTxCookieName)
	if err != nil || c.Value == "" {
		return oidcTx{}, false
	}
	h.mu.Lock()
	tx, ok := h.txs[c.Value]
	delete(h.txs, c.Value)
	h.mu.Unlock()
	if !ok || time.Now().After(tx.expiresAt) {
		return oidcTx{}, false
	}
	return tx, true
}

func (h *OIDCHandler) resolvedRedirectURL(r *http.Request) string {
	if h.redirectURL != "" {
		return h.redirectURL
	}
	scheme := "http"
	if isRequestSecure(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host + "/auth/oidc/callback"
}

func isRequestSecure(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func clearOIDCTxCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure mirrors request transport
		Name:     oidcTxCookieName,
		Value:    "",
		Path:     "/auth/oidc",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   -1,
	})
}

func redirectOIDCError(w http.ResponseWriter, r *http.Request, msg string) {
	q := url.Values{}
	q.Set("oidc_error", msg)
	http.Redirect(w, r, "/?"+q.Encode(), http.StatusFound)
}
