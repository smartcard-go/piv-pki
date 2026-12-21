package ca

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

// AuditChainReport summarizes the integrity check of the audit_logs hash chain.
type AuditChainReport struct {
	Valid           bool
	TotalEntries    int64
	VerifiedEntries int64
	LegacyEntries   int64
	BrokenAtID      int64
	Message         string
}

func computeAuditHash(prevHash, actor, action, targetType, targetID, detail, createdAt string) string {
	h := sha256.New()
	for _, field := range []string{"v1", prevHash, actor, action, targetType, targetID, detail, createdAt} {
		_, _ = h.Write([]byte(field))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Audit appends a tamper-evident SHA-256 hash-chained entry to audit_logs.
// All audit writes should go through this method so the chain remains linear.
func (e *Engine) Audit(ctx context.Context, actor, action, targetType, targetID, detail string) {
	if actor == "" {
		actor = "system"
	}
	createdAt := e.now().Format(time.RFC3339)

	e.auditMu.Lock()
	defer e.auditMu.Unlock()

	prevHash, err := e.q.GetLastAuditHash(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		prevHash = ""
	}
	entryHash := computeAuditHash(prevHash, actor, action, targetType, targetID, detail, createdAt)
	_ = e.q.InsertAuditLog(ctx, sqlcgen.InsertAuditLogParams{
		Actor:      actor,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Detail:     detail,
		CreatedAt:  createdAt,
		PrevHash:   prevHash,
		EntryHash:  entryHash,
	})
}

func (e *Engine) audit(ctx context.Context, actor, action, targetType, targetID, detail string) {
	e.Audit(ctx, actor, action, targetType, targetID, detail)
}

func (e *Engine) auditLocked(ctx context.Context, actor, action, targetType, targetID, detail string) {
	e.Audit(ctx, actor, action, targetType, targetID, detail)
}

// VerifyAuditChain recomputes the SHA-256 hash chain over every row in
// audit_logs in ascending ID order and reports whether any entry was modified,
// deleted, or inserted out of chain.
func (e *Engine) VerifyAuditChain(ctx context.Context) (AuditChainReport, error) {
	e.auditMu.Lock()
	defer e.auditMu.Unlock()

	rows, err := e.q.ListAuditLogsAsc(ctx)
	if err != nil {
		return AuditChainReport{}, fmt.Errorf("list audit logs: %w", err)
	}
	rep := AuditChainReport{
		Valid:        true,
		TotalEntries: int64(len(rows)),
	}
	if len(rows) == 0 {
		rep.Message = "audit log is empty"
		return rep, nil
	}

	var prevHash string
	chainStarted := false
	for i := range rows {
		r := &rows[i]
		if r.EntryHash == "" && r.PrevHash == "" {
			if chainStarted {
				rep.Valid = false
				rep.BrokenAtID = r.ID
				rep.Message = fmt.Sprintf("unhashed entry at id %d after hash chain started", r.ID)
				return rep, nil
			}
			rep.LegacyEntries++
			continue
		}
		chainStarted = true
		if r.PrevHash != prevHash {
			rep.Valid = false
			rep.BrokenAtID = r.ID
			rep.Message = fmt.Sprintf("broken prev_hash link at id %d", r.ID)
			return rep, nil
		}
		want := computeAuditHash(r.PrevHash, r.Actor, r.Action, r.TargetType, r.TargetID, r.Detail, r.CreatedAt)
		if r.EntryHash != want {
			rep.Valid = false
			rep.BrokenAtID = r.ID
			rep.Message = fmt.Sprintf("entry hash mismatch at id %d (possible tampering)", r.ID)
			return rep, nil
		}
		prevHash = r.EntryHash
		rep.VerifiedEntries++
	}
	if rep.LegacyEntries > 0 {
		rep.Message = fmt.Sprintf("verified %d chained entries (%d legacy pre-chain entries)", rep.VerifiedEntries, rep.LegacyEntries)
	} else {
		rep.Message = fmt.Sprintf("all %d audit entries verified", rep.VerifiedEntries)
	}
	return rep, nil
}
