package ca

import (
	"context"
	"strings"
	"testing"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

func TestPKCS12LintAndCardMgmtKey(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	eng, err := New(ctx, sqldb)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)

	if _, _, _, err := eng.InitPKI(ctx, &InitParams{
		Profile:      "piv-i",
		Organization: "Test PKCS12 Org",
		BaseURL:      "http://pki.example.test",
		Passphrase:   "test-passphrase-1234",
		Actor:        "test",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Issue PKCS#12 bundle using go-pkcs12 Modern (AES-256-CBC + SHA-256)
	rec, p12DER, filename, err := eng.IssuePKCS12(ctx, &PKCS12Params{
		CommonName:   "Alice Phone",
		Email:        "alice@example.test",
		Kind:         "smime",
		ValidityDays: 90,
		Passphrase:   "p12-export-secret",
		Actor:        "test",
	})
	if err != nil {
		t.Fatalf("IssuePKCS12: %v", err)
	}
	if !strings.HasSuffix(filename, ".p12") || len(p12DER) == 0 {
		t.Fatalf("unexpected PKCS#12 output: filename=%q len=%d", filename, len(p12DER))
	}
	priv, cert, chain, err := pkcs12.DecodeChain(p12DER, "p12-export-secret")
	if err != nil {
		t.Fatalf("pkcs12.DecodeChain: %v", err)
	}
	if priv == nil || cert == nil || len(chain) < 1 {
		t.Fatalf("expected priv, leaf, and CA chain in .p12, got chain=%d", len(chain))
	}

	// 2. Lint issued certificate via zlint/v3
	rep, err := eng.LintCertificate(ctx, rec.Serial)
	if err != nil {
		t.Fatalf("LintCertificate: %v", err)
	}
	if rep.Serial != rec.Serial {
		t.Fatalf("LintCertificate serial = %q, want %q", rep.Serial, rec.Serial)
	}

	// 3. Per-card randomized AES-256 management key escrow
	holder, err := eng.CreateCardholder(ctx, &sqlcgen.InsertCardholderParams{Name: "Alice", Email: "alice@example.test"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	card, err := eng.CreateCard(ctx, holder.ID, "YubiKey", 365, 3000, "test")
	if err != nil {
		t.Fatal(err)
	}
	const wantKey = "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20"
	if err := eng.SetCardManagementKey(ctx, card.CardUuid, wantKey, "test"); err != nil {
		t.Fatalf("SetCardManagementKey: %v", err)
	}
	gotKey, err := eng.GetCardManagementKey(ctx, card.CardUuid, "test")
	if err != nil {
		t.Fatalf("GetCardManagementKey: %v", err)
	}
	if gotKey != wantKey {
		t.Fatalf("GetCardManagementKey = %q, want %q", gotKey, wantKey)
	}
}
