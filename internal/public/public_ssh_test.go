package public

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
)

func TestPublicSSHCAEndpoints(t *testing.T) {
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
		Organization: "Test SSH Public Org",
		BaseURL:      "http://pki.example.test",
		Passphrase:   "test-passphrase-1234",
		Actor:        "test",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.InitSSHCA(ctx, "user", "ed25519", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.InitSSHCA(ctx, "host", "ed25519", "test"); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(eng)

	for _, tc := range []struct {
		path   string
		prefix string
	}{
		{"/ssh/user-ca.pub", "ssh-ed25519 "},
		{"/ssh/host-ca.pub", "ssh-ed25519 "},
		{"/ssh/known_hosts", "@cert-authority * ssh-ed25519 "},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, tc.path, nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", tc.path, rec.Code)
		}
		if !strings.HasPrefix(rec.Body.String(), tc.prefix) {
			t.Fatalf("GET %s body = %q, want prefix %q", tc.path, rec.Body.String(), tc.prefix)
		}
	}
}
