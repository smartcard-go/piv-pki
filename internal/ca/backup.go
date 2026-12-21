package ca

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// ExpiringItem describes a certificate or PIV card approaching expiry.
type ExpiringItem struct {
	Kind      string `json:"kind"` // "certificate" or "card"
	ID        string `json:"id"`
	Label     string `json:"label"`
	ExpiresAt string `json:"expires_at"`
}

// Backup writes a consistent online SQLite snapshot to destPath using VACUUM INTO
// and enforces 0600 file permissions.
func (e *Engine) Backup(ctx context.Context, sqldb *sql.DB, destPath string) error {
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("ca: backup mkdir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // directory requires owner execute bit (0700)
		return fmt.Errorf("ca: chmod backup dir: %w", err)
	}
	_ = os.Remove(destPath)
	if _, err := sqldb.ExecContext(ctx, `VACUUM INTO ?`, destPath); err != nil {
		return fmt.Errorf("ca: sqlite backup: %w", err)
	}
	if err := os.Chmod(destPath, 0o600); err != nil {
		return fmt.Errorf("ca: chmod backup: %w", err)
	}
	e.audit(ctx, "system", "pki.backup", "database", filepath.Base(destPath), destPath)
	return nil
}

// PruneBackups removes the oldest piv-pki-backup-*.db files in dir so at most
// keep files remain.
func PruneBackups(dir string, keep int) error {
	if keep <= 0 {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var names []string
	for _, ent := range entries {
		if !ent.IsDir() && strings.HasPrefix(ent.Name(), "piv-pki-backup-") && strings.HasSuffix(ent.Name(), ".db") {
			names = append(names, ent.Name())
		}
	}
	slices.Sort(names)
	if len(names) <= keep {
		return nil
	}
	for _, old := range names[:len(names)-keep] {
		_ = os.Remove(filepath.Join(dir, old))
	}
	return nil
}

// ExpiringItems returns active certificates and cards expiring within window.
func (e *Engine) ExpiringItems(ctx context.Context, within time.Duration) ([]ExpiringItem, error) {
	if within <= 0 {
		within = 14 * 24 * time.Hour
	}
	now := e.now()
	cutoff := now.Add(within)
	var out []ExpiringItem

	certs, err := e.q.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	for i := range certs {
		c := &certs[i]
		if c.RevokedAt.Valid {
			continue
		}
		exp, err := time.Parse(time.RFC3339, c.NotAfter)
		if err != nil {
			continue
		}
		if exp.After(now) && !exp.After(cutoff) {
			out = append(out, ExpiringItem{
				Kind:      "certificate:" + c.Kind,
				ID:        c.Serial,
				Label:     c.Subject,
				ExpiresAt: c.NotAfter,
			})
		}
	}

	cards, err := e.q.ListCards(ctx)
	if err != nil {
		return nil, err
	}
	for i := range cards {
		c := &cards[i]
		if c.Status != "active" {
			continue
		}
		exp, err := time.Parse(time.RFC3339, c.ExpiresAt)
		if err != nil {
			continue
		}
		if exp.After(now) && !exp.After(cutoff) {
			out = append(out, ExpiringItem{
				Kind:      "card",
				ID:        c.CardUuid,
				Label:     c.Label,
				ExpiresAt: c.ExpiresAt,
			})
		}
	}
	return out, nil
}
