// Package auth handles admin authentication for piv-pki-server:
//   - scrypt-hashed admin password (stored in SQLite settings)
//   - HttpOnly session cookies for the embedded SvelteKit web UI
//   - Bearer API tokens (pivpki_...) for the CLI
//   - Optional PIV 9A mTLS (via direct TLS peer cert or reverse-proxy SHA-256 header)
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/alexedwards/argon2id"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/scrypt"

	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

const (
	SessionCookieName = "pivpki_session"
	RoleAdmin         = "admin"
	RoleCardholder    = "cardholder"
	adminHashKey      = "admin_password_hash"
	sessionTTL        = 24 * time.Hour

	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 1
	argonKeyLen  = 32
)

// ErrAlreadyConfigured is returned when SetPasswordIfUnconfigured loses a race.
var ErrAlreadyConfigured = errors.New("admin password is already configured")

// Authenticator defines the authentication boundary consumed by internal/api.
type Authenticator interface {
	IsConfigured(ctx context.Context) (bool, error)
	SetPassword(ctx context.Context, password string) error
	SetPasswordIfUnconfigured(ctx context.Context, password string) error
	VerifyPassword(ctx context.Context, password string) (bool, error)
	CreateSession(ctx context.Context, subject string) (string, error)
	CreateSessionWithRole(ctx context.Context, subject, role string) (string, error)
	DeleteSession(ctx context.Context, raw string) error
	CreateAPIToken(ctx context.Context, id, name string, expiresInDays int32) (sqlcgen.ApiToken, string, error)
	Authenticate(ctx context.Context, r *http.Request) (string, bool)
	AuthenticateWithRole(ctx context.Context, r *http.Request) (string, string, bool)
}

// Options configures optional mTLS authentication.
type Options struct {
	MTLSHeader     string   // e.g. "X-Client-Cert-SHA256"
	MTLSAllowedHex []string // uppercase SHA-256 fingerprints allowed as admin
}

// BearerVerifier validates an external bearer token (such as an OIDC JWT) and
// returns the authenticated subject and role.
type BearerVerifier func(ctx context.Context, rawToken string) (subject, role string, ok bool)

// CertVerifier validates a direct TLS peer certificate (e.g. a PIV 9A client
// certificate) against the CA's trust store and revocation table.
type CertVerifier func(ctx context.Context, cert *x509.Certificate) (subject, role string, ok bool)

// Manager provides authentication and token management backed by sqlcgen.Querier.
type Manager struct {
	q              sqlcgen.Querier
	allowed        map[string]bool
	header         string
	setupMu        sync.Mutex
	bearerVerifier BearerVerifier
	certVerifier   CertVerifier
}

// SetBearerVerifier registers an optional fallback verifier for bearer tokens
// (e.g. OIDC JWTs from `piv-pki login --oidc`).
func (m *Manager) SetBearerVerifier(v BearerVerifier) {
	m.bearerVerifier = v
}

// SetCertVerifier registers a CA-backed mTLS client certificate verifier that
// checks chain validity and revocation status on every request.
func (m *Manager) SetCertVerifier(v CertVerifier) {
	m.certVerifier = v
}

// New constructs an auth Manager.
func New(q sqlcgen.Querier, opts Options) *Manager {
	allowed := make(map[string]bool, len(opts.MTLSAllowedHex))
	for _, fp := range opts.MTLSAllowedHex {
		fp = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(fp), ":", ""))
		if fp != "" {
			allowed[fp] = true
		}
	}
	return &Manager{
		q:       q,
		allowed: allowed,
		header:  strings.TrimSpace(opts.MTLSHeader),
	}
}

// IsConfigured reports whether an admin password has been set.
func (m *Manager) IsConfigured(ctx context.Context) (bool, error) {
	_, err := m.q.GetSetting(ctx, adminHashKey)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

var argon2idParams = &argon2id.Params{
	Memory:      argonMemory,
	Iterations:  argonTime,
	Parallelism: argonThreads,
	SaltLength:  16,
	KeyLength:   argonKeyLen,
}

func hashPasswordArgon2id(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("admin password must be at least 8 characters")
	}
	return argon2id.CreateHash(password, argon2idParams)
}

// SetPassword hashes (Argon2id via alexedwards/argon2id) and persists the admin password.
func (m *Manager) SetPassword(ctx context.Context, password string) error {
	encoded, err := hashPasswordArgon2id(password)
	if err != nil {
		return err
	}
	return m.q.SetSetting(ctx, sqlcgen.SetSettingParams{
		Key:       adminHashKey,
		Value:     encoded,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	})
}

// SetPasswordIfUnconfigured atomically sets the initial admin password only if
// none exists yet, preventing TOCTOU setup races.
func (m *Manager) SetPasswordIfUnconfigured(ctx context.Context, password string) error {
	m.setupMu.Lock()
	defer m.setupMu.Unlock()
	encoded, err := hashPasswordArgon2id(password)
	if err != nil {
		return err
	}
	n, err := m.q.SetSettingIfAbsent(ctx, sqlcgen.SetSettingIfAbsentParams{
		Key:       adminHashKey,
		Value:     encoded,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrAlreadyConfigured
	}
	return nil
}

// VerifyPassword checks password against the stored Argon2id (or legacy scrypt) hash.
func (m *Manager) VerifyPassword(ctx context.Context, password string) (bool, error) {
	stored, err := m.q.GetSetting(ctx, adminHashKey)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if strings.HasPrefix(stored, "$argon2id$") {
		return argon2id.ComparePasswordAndHash(password, stored)
	}
	parts := strings.Split(stored, "$")
	switch {
	case len(parts) == 5 && parts[0] == "argon2id":
		var mem, t uint32
		var p uint8
		if _, err := fmt.Sscanf(parts[2], "m=%d,t=%d,p=%d", &mem, &t, &p); err != nil {
			return false, errors.New("corrupt argon2id parameters")
		}
		salt, err := hex.DecodeString(parts[3])
		if err != nil {
			return false, err
		}
		want, err := hex.DecodeString(parts[4])
		if err != nil {
			return false, err
		}
		if len(want) == 0 || len(want) > 1024 {
			return false, errors.New("corrupt argon2id key length")
		}
		got := argon2.IDKey([]byte(password), salt, t, mem, p, uint32(len(want))) //nolint:gosec // bounded to 1..1024 above
		return subtle.ConstantTimeCompare(got, want) == 1, nil
	case len(parts) == 3 && parts[0] == "scrypt":
		salt, err := hex.DecodeString(parts[1])
		if err != nil {
			return false, err
		}
		want, err := hex.DecodeString(parts[2])
		if err != nil {
			return false, err
		}
		got, err := scrypt.Key([]byte(password), salt, 32768, 8, 1, len(want))
		if err != nil {
			return false, err
		}
		return subtle.ConstantTimeCompare(got, want) == 1, nil
	default:
		return false, errors.New("corrupt password hash")
	}
}

// CreateSession creates a new opaque admin session token stored as SHA-256.
func (m *Manager) CreateSession(ctx context.Context, subject string) (string, error) {
	return m.CreateSessionWithRole(ctx, subject, RoleAdmin)
}

// CreateSessionWithRole creates a new opaque session token with an explicit role ("admin" or "cardholder").
func (m *Manager) CreateSessionWithRole(ctx context.Context, subject, role string) (string, error) {
	if role != RoleCardholder {
		role = RoleAdmin
	}
	raw, err := randomToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	if err := m.q.InsertSession(ctx, sqlcgen.InsertSessionParams{
		TokenHash: HashToken(raw),
		Subject:   subject,
		Role:      role,
		ExpiresAt: now.Add(sessionTTL).Format(time.RFC3339),
		CreatedAt: now.Format(time.RFC3339),
	}); err != nil {
		return "", err
	}
	return raw, nil
}

// DeleteSession invalidates a session token.
func (m *Manager) DeleteSession(ctx context.Context, raw string) error {
	if raw == "" {
		return nil
	}
	return m.q.DeleteSession(ctx, HashToken(raw))
}

// CreateAPIToken mints a new CLI Bearer token ("pivpki_<b64url>").
func (m *Manager) CreateAPIToken(ctx context.Context, id, name string, expiresInDays int32) (sqlcgen.ApiToken, string, error) {
	if strings.TrimSpace(name) == "" {
		return sqlcgen.ApiToken{}, "", errors.New("token name is required")
	}
	raw, err := randomToken(32)
	if err != nil {
		return sqlcgen.ApiToken{}, "", err
	}
	secret := "pivpki_" + raw
	prefix := secret[:14]
	now := time.Now().UTC()
	var exp sql.NullString
	if expiresInDays > 0 {
		exp = sql.NullString{String: now.AddDate(0, 0, int(expiresInDays)).Format(time.RFC3339), Valid: true}
	}
	if err := m.q.InsertAPIToken(ctx, sqlcgen.InsertAPITokenParams{
		ID:        id,
		Name:      strings.TrimSpace(name),
		TokenHash: HashToken(secret),
		Prefix:    prefix,
		ExpiresAt: exp,
		CreatedAt: now.Format(time.RFC3339),
	}); err != nil {
		return sqlcgen.ApiToken{}, "", err
	}
	return sqlcgen.ApiToken{
		ID:        id,
		Name:      strings.TrimSpace(name),
		Prefix:    prefix,
		ExpiresAt: exp,
		CreatedAt: now.Format(time.RFC3339),
	}, secret, nil
}

// Authenticate inspects an incoming HTTP request (Bearer token, session cookie,
// or mTLS fingerprint) and returns (subject, true) if authenticated.
func (m *Manager) Authenticate(ctx context.Context, r *http.Request) (string, bool) {
	subj, _, ok := m.AuthenticateWithRole(ctx, r)
	return subj, ok
}

// AuthenticateWithRole inspects an incoming HTTP request and returns (subject, role, ok).
func (m *Manager) AuthenticateWithRole(ctx context.Context, r *http.Request) (subject, role string, ok bool) {
	now := time.Now().UTC()
	if subj, rle, ok := m.authenticateBearer(ctx, r.Header.Get("Authorization"), now); ok {
		return subj, rle, true
	}
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		if subj, rle, ok := m.checkSession(ctx, c.Value, now); ok {
			return subj, rle, true
		}
	}
	if subj, rle, ok := m.authenticateMTLS(ctx, r); ok {
		return subj, rle, true
	}
	return "", "", false
}

func (m *Manager) authenticateBearer(ctx context.Context, hdr string, now time.Time) (subject, role string, ok bool) {
	if len(hdr) <= 7 || !strings.EqualFold(hdr[:7], "bearer ") {
		return "", "", false
	}
	tok := strings.TrimSpace(hdr[7:])
	if tok == "" {
		return "", "", false
	}
	if rec, err := m.q.GetAPITokenByHash(ctx, HashToken(tok)); err == nil {
		if rec.ExpiresAt.Valid {
			if t, err := time.Parse(time.RFC3339, rec.ExpiresAt.String); err == nil && now.After(t) {
				return "", "", false
			}
		}
		_ = m.q.TouchAPIToken(ctx, sqlcgen.TouchAPITokenParams{
			LastUsedAt: sql.NullString{String: now.Format(time.RFC3339), Valid: true},
			ID:         rec.ID,
		})
		return "token:" + rec.Name, RoleAdmin, true
	}
	if subj, rle, ok := m.checkSession(ctx, tok, now); ok {
		return subj, rle, true
	}
	if m.bearerVerifier != nil {
		return m.bearerVerifier(ctx, tok)
	}
	return "", "", false
}

func (m *Manager) authenticateMTLS(ctx context.Context, r *http.Request) (subject, role string, ok bool) {
	if m.header != "" && len(m.allowed) > 0 {
		fp := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(r.Header.Get(m.header)), ":", ""))
		if m.allowed[fp] && len(fp) >= 12 {
			return "mtls:" + fp[:12], RoleAdmin, true
		}
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return m.authenticatePeerCert(ctx, r.TLS.PeerCertificates[0])
	}
	return "", "", false
}

func (m *Manager) authenticatePeerCert(ctx context.Context, peer *x509.Certificate) (subject, role string, ok bool) {
	sum := sha256.Sum256(peer.Raw)
	fp := strings.ToUpper(hex.EncodeToString(sum[:]))
	if m.certVerifier != nil {
		subj, rle, valid := m.certVerifier(ctx, peer)
		if !valid {
			return "", "", false
		}
		if m.allowed[fp] {
			rle = RoleAdmin
		}
		if rle == "" {
			rle = RoleCardholder
		}
		return subj, rle, true
	}
	if m.allowed[fp] {
		return "mtls:" + peer.Subject.CommonName, RoleAdmin, true
	}
	return "", "", false
}

func (m *Manager) checkSession(ctx context.Context, raw string, now time.Time) (subject, role string, ok bool) {
	sess, err := m.q.GetSession(ctx, HashToken(raw))
	if err != nil {
		return "", "", false
	}
	exp, err := time.Parse(time.RFC3339, sess.ExpiresAt)
	if err != nil || now.After(exp) {
		_ = m.q.DeleteSession(ctx, HashToken(raw))
		return "", "", false
	}
	role = sess.Role
	if role == "" {
		role = RoleAdmin
	}
	return sess.Subject, role, true
}

// HashToken returns the lowercase SHA-256 hex digest of a secret token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// RandomToken returns n random bytes encoded as base64url (no padding).
func RandomToken(n int) (string, error) { return randomToken(n) }

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// SessionCookieHeader builds a Set-Cookie header value for raw.
func SessionCookieHeader(raw string, secure bool, maxAge int) string {
	c := &http.Cookie{ //nolint:gosec // Secure is true on TLS and X-Forwarded-Proto: https; HTTP allowed on loopback
		Name:     SessionCookieName,
		Value:    raw,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   maxAge,
	}
	return c.String()
}
