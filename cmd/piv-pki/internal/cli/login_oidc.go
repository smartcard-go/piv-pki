package cli

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/pkg/browser"
	"golang.org/x/oauth2"
)

type oidcLoginOpts struct {
	issuer    string
	clientID  string
	scopes    string
	noBrowser bool
}

func (a *App) runOIDCLogin(ctx context.Context, opts oidcLoginOpts) error {
	baseURL, err := a.serverURL()
	if err != nil {
		return err
	}
	hc := a.httpClient()

	issuer, clientID, err := resolveOIDCParams(ctx, hc, baseURL, opts.issuer, opts.clientID)
	if err != nil {
		return err
	}

	oidcCtx := oidc.ClientContext(ctx, hc)
	provider, err := oidc.NewProvider(oidcCtx, issuer)
	if err != nil {
		return fmt.Errorf("oidc discovery (%s): %w", issuer, err)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen on loopback callback: %w", err)
	}
	defer func() { _ = ln.Close() }()

	oauthCfg := oauth2.Config{
		ClientID:    clientID,
		Endpoint:    provider.Endpoint(),
		RedirectURL: fmt.Sprintf("http://%s/callback", ln.Addr().String()),
		Scopes:      splitScopes(opts.scopes),
	}

	state, err := randomURLToken(24)
	if err != nil {
		return err
	}
	nonce, err := randomURLToken(24)
	if err != nil {
		return err
	}
	verifier := oauth2.GenerateVerifier()

	authURL := oauthCfg.AuthCodeURL(
		state,
		oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("nonce", nonce),
	)

	code, err := a.waitForOIDCCallback(ctx, ln, authURL, state, opts.noBrowser)
	if err != nil {
		return err
	}

	oauthCtx := context.WithValue(ctx, oauth2.HTTPClient, hc)
	tok, err := oauthCfg.Exchange(oauthCtx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return fmt.Errorf("oidc token exchange: %w", err)
	}

	rawIDToken, _ := tok.Extra("id_token").(string)
	if rawIDToken != "" {
		if err := verifyOIDCIDToken(oidcCtx, provider, clientID, rawIDToken, nonce); err != nil {
			return err
		}
	}

	creds := savedCredentials{
		Server:       baseURL,
		AuthType:     "oidc",
		OIDCIssuer:   issuer,
		OIDCClientID: clientID,
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		IDToken:      rawIDToken,
		Expiry:       tok.Expiry.UTC(),
	}
	usedKeyring, err := saveCredentials(&creds)
	if err != nil {
		return fmt.Errorf("save OIDC credentials: %w", err)
	}
	hasRefresh := tok.RefreshToken != ""
	if usedKeyring {
		_, _ = fmt.Fprintf(a.Out, "Authenticated via OIDC! Saved tokens for %s in OS keyring (refresh_token=%v).\n", baseURL, hasRefresh)
	} else {
		p, _ := credentialsPath()
		_, _ = fmt.Fprintf(a.Out, "Authenticated via OIDC! Saved tokens for %s to %s (OS keyring unavailable; refresh_token=%v)\n", baseURL, p, hasRefresh)
	}
	return nil
}

func resolveOIDCParams(ctx context.Context, hc *http.Client, baseURL, issuer, clientID string) (resolvedIssuer, resolvedClientID string, err error) {
	resolvedIssuer = strings.TrimSpace(issuer)
	resolvedClientID = strings.TrimSpace(clientID)
	if resolvedIssuer != "" && resolvedClientID != "" {
		return resolvedIssuer, resolvedClientID, nil
	}
	discIssuer, discClientID, dErr := discoverServerOIDC(ctx, hc, baseURL)
	if dErr != nil {
		return "", "", fmt.Errorf("auto-discover server OIDC config (or pass --oidc-issuer and --oidc-client-id): %w", dErr)
	}
	if resolvedIssuer == "" {
		resolvedIssuer = discIssuer
	}
	if resolvedClientID == "" {
		resolvedClientID = discClientID
	}
	return resolvedIssuer, resolvedClientID, nil
}

func verifyOIDCIDToken(ctx context.Context, provider *oidc.Provider, clientID, rawIDToken, nonce string) error {
	idTok, err := provider.Verifier(&oidc.Config{ClientID: clientID}).Verify(ctx, rawIDToken)
	if err != nil {
		return fmt.Errorf("verify OIDC ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idTok.Nonce), []byte(nonce)) != 1 {
		return errors.New("OIDC ID token nonce mismatch")
	}
	return nil
}

func (a *App) waitForOIDCCallback(ctx context.Context, ln net.Listener, authURL, state string, noBrowser bool) (string, error) {
	codeCh := make(chan string, 1)
	errCh := make(chan error, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		if e := r.URL.Query().Get("error"); e != "" {
			desc := r.URL.Query().Get("error_description")
			http.Error(w, "OIDC login failed: "+e, http.StatusBadRequest)
			select {
			case errCh <- fmt.Errorf("oidc error: %s (%s)", e, desc):
			default:
			}
			return
		}
		gotState := r.URL.Query().Get("state")
		code := r.URL.Query().Get("code")
		if subtle.ConstantTimeCompare([]byte(gotState), []byte(state)) != 1 || code == "" {
			http.Error(w, "invalid OIDC callback", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body style="font-family:system-ui;background:#020617;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh"><div><h2>piv-pki CLI authenticated via OIDC</h2><p>You may close this tab and return to your terminal.</p></div></body></html>`)
		select {
		case codeCh <- code:
		default:
		}
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if sErr := srv.Serve(ln); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			errCh <- sErr
		}
	}()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	_, _ = fmt.Fprintf(a.Out, "Open this URL to sign in with OIDC:\n  %s\n", authURL)
	if !noBrowser {
		_ = browser.OpenURL(authURL)
	}

	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	select {
	case code := <-codeCh:
		return code, nil
	case err := <-errCh:
		return "", err
	case <-waitCtx.Done():
		return "", errors.New("timed out waiting for OIDC browser login")
	}
}

func discoverServerOIDC(ctx context.Context, hc *http.Client, baseURL string) (issuer, clientID string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/auth/oidc/cli-config", http.NoBody)
	if err != nil {
		return "", "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("server returned HTTP %d (is --oidc-issuer enabled on piv-pki-server?)", resp.StatusCode)
	}
	var body struct {
		Issuer   string `json:"issuer"`
		ClientID string `json:"client_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", "", err
	}
	if body.Issuer == "" || body.ClientID == "" {
		return "", "", errors.New("server returned incomplete OIDC config")
	}
	return body.Issuer, body.ClientID, nil
}

func refreshOIDCCredentials(ctx context.Context, hc *http.Client, creds *savedCredentials) (savedCredentials, error) {
	out := *creds
	if out.RefreshToken == "" || out.OIDCIssuer == "" || out.OIDCClientID == "" {
		return out, errors.New("cannot refresh OIDC token without refresh_token, issuer, and client_id")
	}
	oidcCtx := oidc.ClientContext(ctx, hc)
	provider, err := oidc.NewProvider(oidcCtx, out.OIDCIssuer)
	if err != nil {
		return out, err
	}
	oauthCfg := oauth2.Config{
		ClientID: out.OIDCClientID,
		Endpoint: provider.Endpoint(),
	}
	oauthCtx := context.WithValue(ctx, oauth2.HTTPClient, hc)
	ts := oauthCfg.TokenSource(oauthCtx, &oauth2.Token{
		AccessToken:  out.AccessToken,
		RefreshToken: out.RefreshToken,
		Expiry:       time.Unix(0, 0),
	})
	fresh, err := ts.Token()
	if err != nil {
		return out, err
	}
	out.AccessToken = fresh.AccessToken
	if fresh.RefreshToken != "" {
		out.RefreshToken = fresh.RefreshToken
	}
	if idTok, ok := fresh.Extra("id_token").(string); ok && idTok != "" {
		out.IDToken = idTok
	}
	out.Expiry = fresh.Expiry.UTC()
	_, _ = saveCredentials(&out)
	return out, nil
}

func splitScopes(raw string) []string {
	var out []string
	for s := range strings.FieldsSeq(strings.ReplaceAll(raw, ",", " ")) {
		if s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return []string{oidc.ScopeOpenID, "profile", "email", oidc.ScopeOfflineAccess}
	}
	return out
}

func randomURLToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
