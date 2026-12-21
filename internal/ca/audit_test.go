package ca

import (
	"context"
	"testing"

	"github.com/smartcard-go/piv-pki/internal/db"
)

func TestAuditHashChainAndTamperDetection(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	eng, err := New(ctx, sqldb)
	if err != nil {
		t.Fatalf("ca.New: %v", err)
	}
	t.Cleanup(eng.Close)

	eng.Audit(ctx, "admin", "pki.init", "pki", "root", "initialized")
	eng.Audit(ctx, "admin", "cert.issue", "certificate", "1", "CN=alice")
	eng.Audit(ctx, "admin", "cert.revoke", "certificate", "1", "superseded")

	rep, err := eng.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if !rep.Valid || rep.TotalEntries != 3 || rep.VerifiedEntries != 3 || rep.BrokenAtID != 0 {
		t.Fatalf("unexpected valid report: %+v", rep)
	}

	// Tamper with entry #2 directly in SQLite.
	if _, err := sqldb.ExecContext(ctx, `UPDATE audit_logs SET detail = 'CN=mallory' WHERE id = 2`); err != nil {
		t.Fatalf("tamper UPDATE: %v", err)
	}

	tampered, err := eng.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatalf("VerifyAuditChain after tamper: %v", err)
	}
	if tampered.Valid || tampered.BrokenAtID != 2 {
		t.Fatalf("expected tamper detected at id 2, got %+v", tampered)
	}
}
