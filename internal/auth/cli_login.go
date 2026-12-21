package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"uuid"
)

const (
	cliLoginCookieName = "pivpki_cli_tx"
	cliLoginTTL        = 5 * time.Minute
	cliTokenDays       = 90
)

type cliLoginTx struct {
	csrf      string
	callback  string
	state     string
	name      string
	expiresAt time.Time
}

// CLILoginHandler serves /auth/cli/login and /auth/cli/approve so `piv-pki login`
// can authenticate in the browser (via password, OIDC, or passkey) and receive a
// freshly minted API token on its loopback callback listener.
type CLILoginHandler struct {
	auth    Authenticator
	onAudit func(ctx context.Context, actor, tokenID, tokenName string)
	mux     *http.ServeMux
	mu      sync.Mutex
	txs     map[string]cliLoginTx
}

// NewCLILoginHandler constructs a CLILoginHandler.
func NewCLILoginHandler(authMgr Authenticator, onAudit func(ctx context.Context, actor, tokenID, tokenName string)) *CLILoginHandler {
	h := &CLILoginHandler{
		auth:    authMgr,
		onAudit: onAudit,
		mux:     http.NewServeMux(),
		txs:     make(map[string]cliLoginTx),
	}
	h.mux.HandleFunc("GET /auth/cli/login", h.handleLogin)
	h.mux.HandleFunc("POST /auth/cli/approve", h.handleApprove)
	return h
}

// ServeHTTP dispatches /auth/cli/* requests.
func (h *CLILoginHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	h.mux.ServeHTTP(w, r)
}

func (h *CLILoginHandler) handleLogin(w http.ResponseWriter, r *http.Request) {
	cb := strings.TrimSpace(r.URL.Query().Get("callback"))
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		name = "piv-pki-cli"
	}
	if len(name) > 80 {
		name = name[:80]
	}
	if err := validateLoopbackCallback(cb); err != nil {
		http.Error(w, "invalid callback URL: "+err.Error(), http.StatusBadRequest)
		return
	}
	if state == "" {
		http.Error(w, "missing state parameter", http.StatusBadRequest)
		return
	}

	subj, role, ok := h.auth.AuthenticateWithRole(r.Context(), r)
	if !ok {
		q := url.Values{}
		q.Set("next", r.URL.RequestURI())
		http.Redirect(w, r, "/?"+q.Encode(), http.StatusFound)
		return
	}
	if role != RoleAdmin {
		http.Error(w, "administrator privileges are required to authorize CLI tokens", http.StatusForbidden)
		return
	}

	txID, err := randomToken(24)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	csrf, err := randomToken(24)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	now := time.Now()
	h.mu.Lock()
	if len(h.txs) >= 256 {
		for k, v := range h.txs {
			if now.After(v.expiresAt) {
				delete(h.txs, k)
			}
		}
		if len(h.txs) >= 256 {
			h.mu.Unlock()
			http.Error(w, "too many pending CLI login requests; try again shortly", http.StatusTooManyRequests)
			return
		}
	}
	h.txs[txID] = cliLoginTx{
		csrf:      csrf,
		callback:  cb,
		state:     state,
		name:      name,
		expiresAt: now.Add(cliLoginTTL),
	}
	h.mu.Unlock()

	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure mirrors request transport
		Name:     cliLoginCookieName,
		Value:    txID,
		Path:     "/auth/cli",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isRequestSecure(r),
		MaxAge:   int(cliLoginTTL.Seconds()),
	})

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "DENY")
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize piv-pki CLI</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#020617;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px}
.card{background:#0f172a;border:1px solid #1e293b;border-radius:16px;padding:32px;max-width:440px;width:100%%;box-shadow:0 25px 50px -12px rgba(0,0,0,.5)}
h1{margin:0 0 8px;font-size:20px;color:#fff}
p{color:#94a3b8;font-size:14px;line-height:1.5;margin:0 0 20px}
code{background:#1e293b;padding:2px 6px;border-radius:4px;color:#38bdf8;font-size:13px}
button{width:100%%;background:#0284c7;color:#fff;border:none;border-radius:8px;padding:12px 16px;font-size:14px;font-weight:600;cursor:pointer}
button:hover{background:#0369a1}
.meta{font-size:12px;color:#64748b;margin-top:16px;text-align:center}
</style></head><body><div class="card">
<h1>Authorize piv-pki CLI</h1>
<p>Signed in as <code>%s</code>. Approve minting a 90-day API token for <code>%s</code>?</p>
<form method="POST" action="/auth/cli/approve">
<input type="hidden" name="csrf" value="%s">
<button type="submit">Approve CLI Access</button>
</form>
<div class="meta">You can revoke this token anytime under Settings &amp; Tokens.</div>
</div></body></html>`,
		html.EscapeString(subj),
		html.EscapeString(name),
		html.EscapeString(csrf),
	)
}

func (h *CLILoginHandler) handleApprove(w http.ResponseWriter, r *http.Request) {
	subj, role, ok := h.auth.AuthenticateWithRole(r.Context(), r)
	if !ok || role != RoleAdmin {
		http.Error(w, "admin authentication required", http.StatusUnauthorized)
		return
	}
	c, err := r.Cookie(cliLoginCookieName)
	if err != nil || c.Value == "" {
		http.Error(w, "CLI login session expired", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure mirrors request transport
		Name:     cliLoginCookieName,
		Value:    "",
		Path:     "/auth/cli",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isRequestSecure(r),
		MaxAge:   -1,
	})

	h.mu.Lock()
	tx, found := h.txs[c.Value]
	delete(h.txs, c.Value)
	h.mu.Unlock()
	if !found || time.Now().After(tx.expiresAt) {
		http.Error(w, "CLI login session expired", http.StatusBadRequest)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(tx.csrf)) != 1 {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}

	tokenName := "cli:" + tx.name
	rec, secret, err := h.auth.CreateAPIToken(r.Context(), uuid.NewV4().String(), tokenName, cliTokenDays)
	if err != nil {
		http.Error(w, "failed to mint API token: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if h.onAudit != nil {
		h.onAudit(r.Context(), subj, rec.ID, rec.Name)
	}

	dest, err := url.Parse(tx.callback)
	if err != nil {
		http.Error(w, "invalid callback", http.StatusBadRequest)
		return
	}
	q := dest.Query()
	q.Set("token", secret)
	q.Set("state", tx.state)
	dest.RawQuery = q.Encode()
	http.Redirect(w, r, dest.String(), http.StatusFound)
}

func validateLoopbackCallback(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" {
		return errors.New("callback scheme must be http")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || port == "" {
		return errors.New("callback must include host and port")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("callback host must be loopback (127.0.0.1 or ::1)")
	}
	return nil
}
