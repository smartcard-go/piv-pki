// Package ca implements the SQLite-backed PIV Certification Authority engine.
package ca

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
	"github.com/smartcard-go/piv-pki/internal/keystore"
	"github.com/smartcard-go/piv-pki/internal/telemetry"
)

const (
	configSettingKey    = "pki_config"
	defaultCRLValidDays = 7
)

var (
	// ErrNotInitialized is returned before InitPKI has been called.
	ErrNotInitialized = errors.New("ca: PKI is not initialized")
	// ErrAlreadyInitialized is returned if InitPKI is called twice.
	ErrAlreadyInitialized = errors.New("ca: PKI is already initialized")
	// ErrLocked is returned when a signing operation is attempted while locked.
	ErrLocked = errors.New("ca: PKI keys are locked")
	// ErrNotFound is returned when a requested record does not exist.
	ErrNotFound = errors.New("ca: not found")
	// ErrInvalidToken is returned for missing, expired, used, or revoked enrollment tokens.
	ErrInvalidToken = errors.New("ca: invalid or expired enrollment token")
)

// Config extends pki.Config with server-level settings stored in SQLite.
type Config struct {
	pki.Config

	PolicyArc           string   `json:"policy_arc,omitempty"`
	CRLValidityDays     int      `json:"crl_validity_days,omitempty"`
	AttestationRootsPEM []string `json:"attestation_roots_pem,omitempty"`
}

func (c *Config) crlValidity() time.Duration {
	if c.CRLValidityDays > 0 {
		return time.Duration(c.CRLValidityDays) * 24 * time.Hour
	}
	return defaultCRLValidDays * 24 * time.Hour
}

type loadedAuthority struct {
	row    sqlcgen.Authority
	cert   *x509.Certificate
	signer crypto.Signer
}

type pendingEnrollment struct {
	chuidDER []byte
	cvcDER   []byte
	expires  time.Time
}

// Engine is the thread-safe SQLite-backed PIV CA engine.
type Engine struct {
	q   sqlcgen.Querier
	ks  keystore.Provider
	now func() time.Time

	mu          sync.RWMutex
	cfg         *Config
	unlocked    bool
	authorities map[string]*loadedAuthority
	pending     map[string]*pendingEnrollment // keyed by card_uuid
}

// New creates a new Engine backed by sqldb using the default software keystore.
func New(ctx context.Context, sqldb *sql.DB) (*Engine, error) {
	return NewWithKeyStore(ctx, sqlcgen.New(sqldb), keystore.NewSoftware())
}

// NewWithKeyStore creates an Engine with explicit storage and keystore layers.
func NewWithKeyStore(ctx context.Context, q sqlcgen.Querier, ks keystore.Provider) (*Engine, error) {
	e := &Engine{
		q:           q,
		ks:          ks,
		now:         func() time.Time { return time.Now().UTC() },
		authorities: make(map[string]*loadedAuthority),
		pending:     make(map[string]*pendingEnrollment),
	}
	if err := e.loadConfig(ctx); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return e, nil
}

// Queries returns the underlying sqlc Querier handle.
func (e *Engine) Queries() sqlcgen.Querier { return e.q }

// Lock clears all unlocked signing keys and passphrase material from memory.
func (e *Engine) Lock() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ks.Lock()
	e.unlocked = false
	clear(e.authorities)
}

// Close releases all key material held by the keystore.
func (e *Engine) Close() { e.Lock() }

// IsInitialized reports whether the PKI has been initialized.
func (e *Engine) IsInitialized() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg != nil
}

// IsUnlocked reports whether online CA keys are currently unlocked.
func (e *Engine) IsUnlocked() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.unlocked && e.ks.IsUnlocked()
}

// Config returns a copy of the current PKI configuration.
func (e *Engine) Config() (*Config, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.cfg == nil {
		return nil, ErrNotInitialized
	}
	cp := *e.cfg
	if e.cfg.OCSPResponders != nil {
		cp.OCSPResponders = make(map[string]string, len(e.cfg.OCSPResponders))
		maps.Copy(cp.OCSPResponders, e.cfg.OCSPResponders)
	}
	if e.cfg.AttestationRootsPEM != nil {
		cp.AttestationRootsPEM = slices.Clone(e.cfg.AttestationRootsPEM)
	}
	return &cp, nil
}

func (e *Engine) loadConfig(ctx context.Context) error {
	raw, err := e.q.GetSetting(ctx, configSettingKey)
	if err != nil {
		return err
	}
	var cfg Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return fmt.Errorf("ca: decode config: %w", err)
	}
	e.cfg = &cfg
	return nil
}

func (e *Engine) saveConfigLocked(ctx context.Context) error {
	b, err := json.Marshal(e.cfg)
	if err != nil {
		return err
	}
	return e.q.SetSetting(ctx, sqlcgen.SetSettingParams{
		Key:       configSettingKey,
		Value:     string(b),
		UpdatedAt: e.now().Format(time.RFC3339),
	})
}

// Unlock loads all online authority private keys via the configured keystore.
func (e *Engine) Unlock(ctx context.Context, passphrase string) error {
	if passphrase == "" {
		return errors.New("ca: passphrase is required")
	}
	pw := []byte(passphrase)
	defer clear(pw)

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg == nil {
		return ErrNotInitialized
	}
	rows, err := e.q.ListAuthorities(ctx)
	if err != nil {
		return err
	}
	records := make([]keystore.Record, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		records = append(records, keystore.Record{
			Name:      r.Name,
			IsOffline: r.IsOffline != 0,
			Wrapped:   []byte(r.KeyPem),
		})
	}
	if err := e.ks.Unlock(pw, records); err != nil {
		return fmt.Errorf("ca: %w", err)
	}
	loaded := make(map[string]*loadedAuthority, len(rows))
	for i := range rows {
		r := &rows[i]
		la := &loadedAuthority{row: *r}
		if strings.TrimSpace(r.CertPem) != "" {
			cert, err := parseCertPEM(r.CertPem)
			if err != nil {
				return fmt.Errorf("ca: parse cert %s: %w", r.Name, err)
			}
			la.cert = cert
		}
		if s, ok := e.ks.Signer(r.Name); ok {
			la.signer = s
		}
		loaded[r.Name] = la
	}
	e.authorities = loaded
	e.unlocked = true
	return nil
}

// DashboardStats bundles overview counters and recent audit entries.
type DashboardStats struct {
	Initialized  bool
	Unlocked     bool
	Organization string
	Profile      string
	Counts       sqlcgen.CountStatsRow
	RecentAudit  []sqlcgen.AuditLog
}

// GetDashboard returns summary stats and recent audit entries.
func (e *Engine) GetDashboard(ctx context.Context) (*DashboardStats, error) {
	e.mu.RLock()
	init := e.cfg != nil
	unlocked := e.unlocked
	var org, prof string
	if e.cfg != nil {
		org = e.cfg.Organization
		prof = e.cfg.Profile.String()
	}
	e.mu.RUnlock()

	expSoon := e.now().AddDate(0, 0, 30).Format(time.RFC3339)
	counts, err := e.q.CountStats(ctx, expSoon)
	if err != nil {
		return nil, err
	}
	logs, err := e.q.ListAuditLogs(ctx, sqlcgen.ListAuditLogsParams{Limit: 10, Offset: 0})
	if err != nil {
		return nil, err
	}
	return &DashboardStats{
		Initialized:  init,
		Unlocked:     unlocked,
		Organization: org,
		Profile:      prof,
		Counts:       counts,
		RecentAudit:  logs,
	}, nil
}

// Maintain runs periodic housekeeping: prune expired sessions, re-sign CRLs
// with < 1/3 lifetime remaining, and rotate OCSP responder certs with < 15d.
func (e *Engine) Maintain(ctx context.Context) error {
	now := e.now()
	_ = e.q.DeleteExpiredSessions(ctx, now.Format(time.RFC3339))

	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.unlocked || e.cfg == nil {
		return nil
	}
	for issuer, respName := range e.cfg.OCSPResponders {
		la, ok := e.authorities[respName]
		if !ok || la.cert == nil || la.cert.NotAfter.Sub(now) < 15*24*time.Hour {
			if _, err := e.rotateOCSPLocked(ctx, issuer, now, "scheduler"); err != nil {
				return err
			}
		}
	}
	for _, la := range e.authorities {
		if la.row.Role != pki.RoleRoot.String() && la.row.Role != pki.RoleIssuing.String() {
			continue
		}
		if la.signer == nil || la.cert == nil {
			continue
		}
		latest, err := e.q.GetLatestCRL(ctx, sqlcgen.GetLatestCRLParams{Issuer: la.row.Name, IsDelta: 0})
		needs := errors.Is(err, sql.ErrNoRows)
		if err == nil {
			tu, err1 := time.Parse(time.RFC3339, latest.ThisUpdate)
			nu, err2 := time.Parse(time.RFC3339, latest.NextUpdate)
			if err1 != nil || err2 != nil || now.After(tu.Add(nu.Sub(tu)*2/3)) {
				needs = true
			}
		}
		if needs {
			if err := e.buildCRLLocked(ctx, la, false, now); err != nil {
				return err
			}
		}
	}
	for k, p := range e.pending {
		if now.After(p.expires) {
			delete(e.pending, k)
		}
	}
	return nil
}

// ListAuditLogs returns audit log entries newest first.
func (e *Engine) ListAuditLogs(ctx context.Context, limit, offset int32) ([]sqlcgen.AuditLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	return e.q.ListAuditLogs(ctx, sqlcgen.ListAuditLogsParams{Limit: int64(limit), Offset: int64(offset)})
}

func (e *Engine) audit(ctx context.Context, actor, action, targetType, targetID, detail string) {
	if actor == "" {
		actor = "system"
	}
	_ = e.q.InsertAuditLog(ctx, sqlcgen.InsertAuditLogParams{
		Actor:      actor,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Detail:     detail,
		CreatedAt:  e.now().Format(time.RFC3339),
	})
}

func (e *Engine) auditLocked(ctx context.Context, actor, action, targetType, targetID, detail string) {
	e.audit(ctx, actor, action, targetType, targetID, detail)
}

func (e *Engine) requireUnlockedLocked() error {
	if e.cfg == nil {
		return ErrNotInitialized
	}
	if !e.unlocked {
		return ErrLocked
	}
	return nil
}

func (e *Engine) storeAuthorityLocked(ctx context.Context, name string, role pki.Role, issuer string, alg pki.Algorithm, cert *x509.Certificate, key crypto.Signer, pw []byte, now time.Time) (*loadedAuthority, error) {
	var keyPEM []byte
	var err error
	if len(pw) > 0 {
		keyPEM, err = e.ks.WrapWith(key, pw)
	} else {
		keyPEM, err = e.ks.Wrap(key)
	}
	if err != nil {
		return nil, err
	}
	e.ks.PutSigner(name, key)
	row := sqlcgen.Authority{
		Name:      name,
		Role:      role.String(),
		Issuer:    issuer,
		Algorithm: alg.String(),
		IsOffline: 0,
		CertPem:   encodeCertPEM(cert.Raw),
		KeyPem:    string(keyPEM),
		Serial:    pki.SerialHex(cert.SerialNumber),
		NotBefore: cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:  cert.NotAfter.UTC().Format(time.RFC3339),
		CreatedAt: now.Format(time.RFC3339),
	}
	if err := e.q.InsertAuthority(ctx, authorityInsertParams(&row)); err != nil {
		return nil, err
	}
	if err := e.recordCertificateLocked(ctx, cert, issuer, role.String(), "", ""); err != nil {
		return nil, err
	}
	return &loadedAuthority{row: row, cert: cert, signer: key}, nil
}

func (e *Engine) recordCertificateLocked(ctx context.Context, cert *x509.Certificate, issuer, kind, cardUUID, cardholderID string) error {
	sum := sha256.Sum256(cert.Raw)
	if err := e.q.InsertCertificate(ctx, sqlcgen.InsertCertificateParams{
		Serial:            pki.SerialHex(cert.SerialNumber),
		Issuer:            issuer,
		Kind:              kind,
		Subject:           cert.Subject.String(),
		CardUuid:          cardUUID,
		CardholderID:      cardholderID,
		Sha256Fingerprint: strings.ToUpper(hex.EncodeToString(sum[:])),
		NotBefore:         cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:          cert.NotAfter.UTC().Format(time.RFC3339),
		CertPem:           encodeCertPEM(cert.Raw),
		CreatedAt:         e.now().Format(time.RFC3339),
	}); err != nil {
		return err
	}
	source := "ca"
	switch {
	case cardUUID != "":
		source = "piv"
	case kind == "acme":
		source = "acme"
	case kind == "est":
		source = "est"
	}
	telemetry.RecordCertIssued(ctx, kind, cert.PublicKeyAlgorithm.String(), source, 0)
	return nil
}

func authorityInsertParams(r *sqlcgen.Authority) sqlcgen.InsertAuthorityParams {
	return sqlcgen.InsertAuthorityParams{
		Name:      r.Name,
		Role:      r.Role,
		Issuer:    r.Issuer,
		Algorithm: r.Algorithm,
		IsOffline: r.IsOffline,
		CertPem:   r.CertPem,
		KeyPem:    r.KeyPem,
		Serial:    r.Serial,
		NotBefore: r.NotBefore,
		NotAfter:  r.NotAfter,
		CrlNumber: r.CrlNumber,
		CreatedAt: r.CreatedAt,
	}
}

func parseCertPEM(s string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, errors.New("ca: invalid certificate PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

func encodeCertPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
