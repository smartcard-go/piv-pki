package ca

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

// BackupDestination abstracts where online SQLite backups are stored and pruned
// (local filesystem by default; extensible to S3/R2/WebDAV/etc.).
type BackupDestination interface {
	Save(ctx context.Context, name string, r io.Reader) error
	Prune(ctx context.Context, keep int) error
}

// LocalBackupDir stores 0600 backup files in a local directory (0700).
type LocalBackupDir struct {
	Dir string
}

// Save writes r atomically to Dir/name with 0600 permissions.
func (d LocalBackupDir) Save(_ context.Context, name string, r io.Reader) error {
	if err := os.MkdirAll(d.Dir, 0o700); err != nil {
		return fmt.Errorf("ca: backup mkdir: %w", err)
	}
	if err := os.Chmod(d.Dir, 0o700); err != nil { //nolint:gosec // directory requires owner execute bit (0700)
		return fmt.Errorf("ca: chmod backup dir: %w", err)
	}
	dest := filepath.Join(d.Dir, filepath.Base(name))
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // operator-configured backup dir
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		_ = f.Close()
		_ = os.Remove(dest)
		return err
	}
	return f.Close()
}

// Prune removes the oldest piv-pki-backup-* files so at most keep remain.
func (d LocalBackupDir) Prune(_ context.Context, keep int) error {
	return PruneBackups(d.Dir, keep)
}

// ExpiringItem describes a certificate or PIV card approaching expiry.
type ExpiringItem struct {
	Kind      string `json:"kind"` // "certificate:<kind>" or "card"
	ID        string `json:"id"`
	Label     string `json:"label"`
	Email     string `json:"email,omitempty"`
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

// ParseAgeRecipients parses post-quantum hybrid age1pq1... recipients.
func ParseAgeRecipients(raw []string) ([]age.Recipient, error) {
	var out []age.Recipient
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		rs, err := age.ParsePostQuantumRecipients(strings.NewReader(s))
		if err != nil {
			return nil, fmt.Errorf("ca: parse post-quantum age recipient: %w", err)
		}
		out = append(out, rs...)
	}
	if len(out) == 0 {
		return nil, errors.New("ca: at least one post-quantum age1pq1... recipient is required")
	}
	return out, nil
}

// BackupAge writes a consistent online SQLite snapshot encrypted with
// filippo.io/age to destPath (0600 permissions). The temporary plaintext
// snapshot is always removed before returning.
func (e *Engine) BackupAge(ctx context.Context, sqldb *sql.DB, destPath string, recipientStrs []string) error {
	recipients, err := ParseAgeRecipients(recipientStrs)
	if err != nil {
		return err
	}
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("ca: backup mkdir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // directory requires owner execute bit (0700)
		return fmt.Errorf("ca: chmod backup dir: %w", err)
	}

	tmpPath := destPath + ".tmp.db"
	_ = os.Remove(tmpPath)
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := sqldb.ExecContext(ctx, `VACUUM INTO ?`, tmpPath); err != nil {
		return fmt.Errorf("ca: sqlite backup: %w", err)
	}
	_ = os.Chmod(tmpPath, 0o600)

	in, err := os.Open(tmpPath) //nolint:gosec // temp file created in controlled backup directory
	if err != nil {
		return fmt.Errorf("ca: open backup temp: %w", err)
	}
	defer func() { _ = in.Close() }()

	out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // operator-configured backup path
	if err != nil {
		return fmt.Errorf("ca: create age backup: %w", err)
	}
	w, err := age.Encrypt(out, recipients...)
	if err != nil {
		_ = out.Close()
		_ = os.Remove(destPath)
		return fmt.Errorf("ca: init age encryption: %w", err)
	}
	if _, err := io.Copy(w, in); err != nil {
		_ = w.Close()
		_ = out.Close()
		_ = os.Remove(destPath)
		return fmt.Errorf("ca: encrypt backup: %w", err)
	}
	if err := w.Close(); err != nil {
		_ = out.Close()
		_ = os.Remove(destPath)
		return fmt.Errorf("ca: finalize age backup: %w", err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("ca: close age backup: %w", err)
	}
	e.audit(ctx, "system", "pki.backup_age", "database", filepath.Base(destPath), fmt.Sprintf("recipients=%d", len(recipients)))
	return nil
}

// PruneBackups removes the oldest piv-pki-backup-*.db and piv-pki-backup-*.db.age
// files in dir so at most keep files remain.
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
		if !ent.IsDir() && strings.HasPrefix(ent.Name(), "piv-pki-backup-") &&
			(strings.HasSuffix(ent.Name(), ".db") || strings.HasSuffix(ent.Name(), ".db.age")) {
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

// ExpiringItems returns active certificates and cards expiring within window,
// annotated with cardholder email addresses when available.
func (e *Engine) ExpiringItems(ctx context.Context, within time.Duration) ([]ExpiringItem, error) {
	if within <= 0 {
		within = 14 * 24 * time.Hour
	}
	now := e.now()
	cutoff := now.Add(within)

	cards, err := e.q.ListCards(ctx)
	if err != nil {
		return nil, err
	}
	cardEmail := e.buildCardEmailMap(ctx, cards)

	certs, err := e.q.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	var out []ExpiringItem
	for i := range certs {
		c := &certs[i]
		if c.RevokedAt.Valid || !expiresInWindow(c.NotAfter, now, cutoff) {
			continue
		}
		out = append(out, ExpiringItem{
			Kind:      "certificate:" + c.Kind,
			ID:        c.Serial,
			Label:     c.Subject,
			Email:     certOwnerEmail(c.CardUuid, c.CertPem, cardEmail),
			ExpiresAt: c.NotAfter,
		})
	}
	for i := range cards {
		c := &cards[i]
		if c.Status != "active" || !expiresInWindow(c.ExpiresAt, now, cutoff) {
			continue
		}
		out = append(out, ExpiringItem{
			Kind:      "card",
			ID:        c.CardUuid,
			Label:     c.Label,
			Email:     cardEmail[c.CardUuid],
			ExpiresAt: c.ExpiresAt,
		})
	}
	return out, nil
}

func (e *Engine) buildCardEmailMap(ctx context.Context, cards []sqlcgen.Card) map[string]string {
	holderEmail := make(map[string]string)
	if holders, err := e.q.ListCardholders(ctx); err == nil {
		for i := range holders {
			if holders[i].Email != "" {
				holderEmail[holders[i].ID] = holders[i].Email
			}
		}
	}
	cardEmail := make(map[string]string, len(cards))
	for i := range cards {
		if em := holderEmail[cards[i].CardholderID]; em != "" {
			cardEmail[cards[i].CardUuid] = em
		}
	}
	return cardEmail
}

func certOwnerEmail(cardUUID, certPEM string, cardEmail map[string]string) string {
	if cardUUID != "" {
		if em := cardEmail[cardUUID]; em != "" {
			return em
		}
	}
	if parsed, err := parseCertPEM(certPEM); err == nil && len(parsed.EmailAddresses) > 0 {
		return parsed.EmailAddresses[0]
	}
	return ""
}

func expiresInWindow(ts string, now, cutoff time.Time) bool {
	exp, err := time.Parse(time.RFC3339, ts)
	return err == nil && exp.After(now) && !exp.After(cutoff)
}
