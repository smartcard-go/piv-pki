package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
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
	AllowGroups  []string
	AdminGroups  []string
	GroupsClaim  string
	SelfService  bool
	DisplayName  string
	HTTPClient   *http.Client
	OnLogin      func(ctx context.Context, subject, role string)
}

type oidcTx struct {
	state       string
	nonce       string
	verifier    string
	redirectURL string
	nextURL     string
	expiresAt   time.Time
}

// OIDCHandler serves /auth/oidc/login, /auth/oidc/callback, and
// /auth/oidc/cli-config using Authorization Code Flow with PKCE (S256) and
// OIDC ID token verification.
type OIDCHandler struct {
	auth        Authenticator
	issuerURL   string
	endpoint    oauth2.Endpoint
	clientID    string
	clientSec   string
	redirectURL string
	displayName string
	groupsClaim string
	selfService bool
	verifier    *oidc.IDTokenVerifier
	allowEmails map[string]bool
	allowGroups map[string]bool
	adminGroups map[string]bool
	httpClient  *http.Client
	onLogin     func(ctx context.Context, subject, role string)
	mux         *http.ServeMux

	mu  sync.Mutex
	txs map[string]oidcTx
}

// NewOIDCHandler performs OIDC discovery against cfg.IssuerURL and builds an
// HTTP handler for /auth/oidc/login and /auth/oidc/callback.
func NewOIDCHandler(ctx context.Context, authMgr Authenticator, cfg *OIDCConfig) (*OIDCHandler, error) {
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
	display := strings.TrimSpace(cfg.DisplayName)
	if display == "" {
		display = "Single Sign-On (OIDC)"
	}
	groupsClaim := strings.TrimSpace(cfg.GroupsClaim)
	if groupsClaim == "" {
		groupsClaim = "groups"
	}

	h := &OIDCHandler{
		auth:        authMgr,
		issuerURL:   issuer,
		endpoint:    provider.Endpoint(),
		clientID:    clientID,
		clientSec:   cfg.ClientSecret,
		redirectURL: strings.TrimSpace(cfg.RedirectURL),
		displayName: display,
		groupsClaim: groupsClaim,
		selfService: cfg.SelfService,
		verifier:    provider.Verifier(&oidc.Config{ClientID: clientID}),
		allowEmails: normalizeSet(cfg.AllowEmails),
		allowGroups: normalizeSet(cfg.AllowGroups),
		adminGroups: normalizeSet(cfg.AdminGroups),
		httpClient:  cfg.HTTPClient,
		onLogin:     cfg.OnLogin,
		mux:         http.NewServeMux(),
		txs:         make(map[string]oidcTx),
	}
	h.mux.HandleFunc("GET /auth/oidc/login", h.handleLogin)
	h.mux.HandleFunc("GET /auth/oidc/callback", h.handleCallback)
	h.mux.HandleFunc("GET /auth/oidc/cli-config", h.handleCLIConfig)
	return h, nil
}

func (h *OIDCHandler) handleCLIConfig(w http.ResponseWriter, _ *http.Request) {
	b, err := json.Marshal(map[string]string{
		"issuer":    h.issuerURL,
		"client_id": h.clientID,
	})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

// VerifyBearerToken verifies an OIDC JWT presented in Authorization: Bearer
// using the provider's JWKS and applies the same email/group/role policy as
// browser OIDC login.
func (h *OIDCHandler) VerifyBearerToken(ctx context.Context, rawToken string) (subject, role string, ok bool) {
	if strings.Count(rawToken, ".") != 2 {
		return "", "", false
	}
	if h.httpClient != nil {
		ctx = oidc.ClientContext(ctx, h.httpClient)
	}
	idToken, err := h.verifier.Verify(ctx, rawToken)
	if err != nil {
		return "", "", false
	}
	identity, resolvedRole, err := h.resolveIdentityAndRole(idToken)
	if err != nil {
		return "", "", false
	}
	return "oidc:" + identity, resolvedRole, true
}

func normalizeSet(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, s := range items {
		if norm := strings.ToLower(strings.TrimSpace(s)); norm != "" {
			out[norm] = true
		}
	}
	return out
}

// DisplayName returns the configured label for the OIDC login button.
func (h *OIDCHandler) DisplayName() string {
	return h.displayName
}

// ServeHTTP dispatches /auth/oidc/* requests.
func (h *OIDCHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	h.mux.ServeHTTP(w, r)
}

func (h *OIDCHandler) oauth2Config(redirectURL string) oauth2.Config {
	scopes := []string{oidc.ScopeOpenID, "profile", "email"}
	if len(h.allowGroups) > 0 || len(h.adminGroups) > 0 {
		scopes = append(scopes, "groups")
	}
	return oauth2.Config{
		ClientID:     h.clientID,
		ClientSecret: h.clientSec,
		Endpoint:     h.endpoint,
		RedirectURL:  redirectURL,
		Scopes:       scopes,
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

	if !h.storeTx(txID, oidcTx{
		state:       state,
		nonce:       nonce,
		verifier:    verifier,
		redirectURL: redirectURL,
		nextURL:     sanitizeNextURL(r.URL.Query().Get("next")),
		expiresAt:   time.Now().Add(oidcTxTTL),
	}) {
		http.Error(w, "too many pending OIDC login attempts; try again shortly", http.StatusTooManyRequests)
		return
	}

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

	identity, role, err := h.resolveIdentityAndRole(idToken)
	if err != nil {
		redirectOIDCError(w, r, err.Error())
		return
	}

	subject := "oidc:" + identity
	sessionTok, err := h.auth.CreateSessionWithRole(r.Context(), subject, role)
	if err != nil {
		redirectOIDCError(w, r, "failed to create session")
		return
	}
	w.Header().Add("Set-Cookie", SessionCookieHeader(sessionTok, secure, int(sessionTTL.Seconds())))
	if h.onLogin != nil {
		h.onLogin(r.Context(), subject, role)
	}
	dest := "/"
	if tx.nextURL != "" {
		dest = tx.nextURL
	}
	http.Redirect(w, r, dest, http.StatusFound)
}

func (h *OIDCHandler) resolveIdentityAndRole(idToken *oidc.IDToken) (identity, role string, err error) {
	var claims struct {
		Email             string `json:"email"`
		EmailVerified     *bool  `json:"email_verified"`
		PreferredUsername string `json:"preferred_username"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return "", "", errors.New("failed to parse OIDC claims")
	}

	var rawClaims map[string]any
	_ = idToken.Claims(&rawClaims)
	groups := extractGroups(rawClaims[h.groupsClaim])

	email := strings.TrimSpace(claims.Email)
	emailTrusted := email != "" && (claims.EmailVerified == nil || *claims.EmailVerified)
	sub := strings.TrimSpace(idToken.Subject)

	emailAllowed := (emailTrusted && h.allowEmails[strings.ToLower(email)]) ||
		(sub != "" && h.allowEmails[strings.ToLower(sub)])
	inAdminGroup := hasAnyGroup(groups, h.adminGroups)
	inAllowGroup := hasAnyGroup(groups, h.allowGroups)

	role, err = h.decideRole(emailAllowed, inAdminGroup, inAllowGroup)
	if err != nil {
		return "", "", err
	}

	switch {
	case emailTrusted:
		return email, role, nil
	case strings.TrimSpace(claims.PreferredUsername) != "":
		return strings.TrimSpace(claims.PreferredUsername), role, nil
	case sub != "":
		return sub, role, nil
	default:
		return "", "", errors.New("OIDC token missing subject claim")
	}
}

func (h *OIDCHandler) decideRole(emailAllowed, inAdminGroup, inAllowGroup bool) (string, error) {
	groupOK := len(h.allowGroups) == 0 || inAllowGroup

	if len(h.adminGroups) > 0 {
		if inAdminGroup || emailAllowed {
			return RoleAdmin, nil
		}
		if h.selfService && groupOK {
			return RoleCardholder, nil
		}
		return "", errors.New("account is not authorized for piv-pki access")
	}

	if len(h.allowEmails) > 0 {
		if emailAllowed {
			return RoleAdmin, nil
		}
		if h.selfService && groupOK {
			return RoleCardholder, nil
		}
		return "", errors.New("account is not authorized for piv-pki access")
	}

	if len(h.allowGroups) > 0 {
		if inAllowGroup {
			return RoleAdmin, nil
		}
		return "", errors.New("account is not in an allowed OIDC group")
	}

	return RoleAdmin, nil
}

func extractGroups(raw any) []string {
	switch v := raw.(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				if norm := strings.ToLower(strings.TrimSpace(s)); norm != "" {
					out = append(out, norm)
				}
			}
		}
		return out
	case string:
		var out []string
		for part := range strings.FieldsFuncSeq(v, func(r rune) bool { return r == ',' || r == ' ' }) {
			if norm := strings.ToLower(strings.TrimSpace(part)); norm != "" {
				out = append(out, norm)
			}
		}
		return out
	default:
		return nil
	}
}

func hasAnyGroup(userGroups []string, allowed map[string]bool) bool {
	for _, g := range userGroups {
		if allowed[g] {
			return true
		}
	}
	return false
}

func sanitizeNextURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, `/\`) {
		return ""
	}
	return raw
}

func (h *OIDCHandler) storeTx(id string, tx oidcTx) bool {
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.txs) >= oidcMaxPending {
		for k, v := range h.txs {
			if now.After(v.expiresAt) {
				delete(h.txs, k)
			}
		}
		if len(h.txs) >= oidcMaxPending {
			return false
		}
	}
	h.txs[id] = tx
	return true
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
	return trustedProxiesFromCtx(r.Context()).IsRequestSecure(r)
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
