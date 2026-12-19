package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/smartcard-go/piv-pki/internal/auth"
)

func TestCLILoginLoopbackValidationAndApproval(t *testing.T) {
	mgr := newTestAuthManager(t)
	var auditedActor, auditedName string
	h := auth.NewCLILoginHandler(mgr, func(_ context.Context, actor, _, tokenName string) {
		auditedActor = actor
		auditedName = tokenName
	})

	// Non-loopback callback must be rejected.
	badReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://pki.example.com/auth/cli/login?callback=https://evil.example.com/cb&state=abc", nil)
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("non-loopback callback status = %d, want 400", badRec.Code)
	}

	// Unauthenticated request redirects to /?next=...
	unauthReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://pki.example.com/auth/cli/login?callback=http://127.0.0.1:43210/cb&state=s1&name=workstation", nil)
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusFound || !strings.HasPrefix(unauthRec.Header().Get("Location"), "/?next=") {
		t.Fatalf("unauthenticated redirect = (%d, %q), want (302, /?next=...)", unauthRec.Code, unauthRec.Header().Get("Location"))
	}

	// Authenticated admin gets approval HTML page with CSRF token.
	sessTok, err := mgr.CreateSessionWithRole(t.Context(), "admin", auth.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	sessCookie := &http.Cookie{Name: auth.SessionCookieName, Value: sessTok}

	loginReq := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://pki.example.com/auth/cli/login?callback=http://127.0.0.1:43210/cb&state=s1&name=workstation", nil)
	loginReq.AddCookie(sessCookie)
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("authenticated CLI login page status = %d, want 200", loginRec.Code)
	}
	body := loginRec.Body.String()
	_, after, ok := strings.Cut(body, `name="csrf" value="`)
	if !ok {
		t.Fatal("missing csrf hidden input in approval page")
	}
	csrf, _, _ := strings.Cut(after, `"`)

	// Approve POST mints API token and redirects to loopback callback.
	form := url.Values{"csrf": {csrf}}.Encode()
	appReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		"https://pki.example.com/auth/cli/approve", strings.NewReader(form))
	appReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	appReq.AddCookie(sessCookie)
	for _, c := range loginRec.Result().Cookies() {
		appReq.AddCookie(c)
	}
	appRec := httptest.NewRecorder()
	h.ServeHTTP(appRec, appReq)
	if appRec.Code != http.StatusFound {
		t.Fatalf("approve status = %d, want 302 (body: %s)", appRec.Code, appRec.Body.String())
	}
	loc, err := url.Parse(appRec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Host != "127.0.0.1:43210" || loc.Query().Get("state") != "s1" || !strings.HasPrefix(loc.Query().Get("token"), "pivpki_") {
		t.Fatalf("unexpected callback redirect: %s", loc)
	}
	if auditedActor != "admin" || auditedName != "cli:workstation" {
		t.Fatalf("audit = (%q, %q), want (admin, cli:workstation)", auditedActor, auditedName)
	}
}
