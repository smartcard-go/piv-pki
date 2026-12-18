// Package ca implements the SQLite-backed PIV Certification Authority engine.
package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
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
	"uuid"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/piv"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
	"github.com/smartcard-go/piv-pki/internal/keystore"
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
	db  *sql.DB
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
	return NewWithKeyStore(ctx, sqldb, sqlcgen.New(sqldb), keystore.NewSoftware())
}

// NewWithKeyStore creates an Engine with explicit storage and keystore layers.
func NewWithKeyStore(ctx context.Context, sqldb *sql.DB, q sqlcgen.Querier, ks keystore.Provider) (*Engine, error) {
	e := &Engine{
		db:          sqldb,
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

// InitParams configures InitPKI.
type InitParams struct {
	Profile            string
	Organization       string
	Country            string
	BaseURL            string
	PolicyArc          string
	AgencyCode         int32
	SystemCode         int32
	Passphrase         string
	OfflineRootCertPEM string
	Actor              string
}

// InitPKI initializes the PKI hierarchy in SQLite. If OfflineRootCertPEM is
// empty, an online Root CA, Issuing CA, Content Signing certificate, and
// delegated OCSP responder are created together with initial CRLs. If
// OfflineRootCertPEM is set, the Root CA is stored as offline and an Issuing
// CA CSR is returned for offline signing.
func (e *Engine) InitPKI(ctx context.Context, p *InitParams) (*Config, []sqlcgen.Authority, string, error) {
	if strings.TrimSpace(p.Organization) == "" {
		return nil, nil, "", errors.New("ca: organization is required")
	}
	if len(p.Passphrase) < 8 {
		return nil, nil, "", errors.New("ca: passphrase must be at least 8 characters")
	}
	prof := pki.ProfilePIVI
	if strings.EqualFold(strings.TrimSpace(p.Profile), "piv") {
		prof = pki.ProfilePIV
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg != nil {
		return nil, nil, "", ErrAlreadyInitialized
	}

	base := pki.DefaultConfig(prof, strings.TrimSpace(p.Organization))
	base.Country = strings.ToUpper(strings.TrimSpace(p.Country))
	base.BaseURL = strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
	if prof == pki.ProfilePIV {
		base.FASCN = pki.FASCNCodes{
			AgencyCode: fmt.Sprintf("%04d", p.AgencyCode),
			SystemCode: fmt.Sprintf("%04d", p.SystemCode),
		}
	}
	arc := strings.TrimSpace(p.PolicyArc)
	if arc != "" {
		pols, err := pki.PoliciesUnder(arc)
		if err != nil {
			return nil, nil, "", err
		}
		base.Policies = pols
	} else {
		// Derive arc from generated authentication policy OID (strip ".1").
		s := base.Policies.Authentication.String()
		arc = strings.TrimSuffix(s, ".1")
	}
	base.IssuingCA = "issuing"
	base.ContentSigning = "content-signing"
	base.OCSPResponders = map[string]string{}

	if err := base.Validate(); err != nil {
		return nil, nil, "", err
	}

	now := e.now()
	pw := []byte(p.Passphrase)
	cfg := &Config{
		Config:          base,
		PolicyArc:       arc,
		CRLValidityDays: defaultCRLValidDays,
	}

	if strings.TrimSpace(p.OfflineRootCertPEM) != "" {
		return e.initOfflineRootLocked(ctx, cfg, p.OfflineRootCertPEM, p.Actor, pw, now)
	}
	return e.initOnlineLocked(ctx, cfg, p.Actor, pw, now)
}

func (e *Engine) initOfflineRootLocked(ctx context.Context, cfg *Config, offlineRootPEM, actor string, pw []byte, now time.Time) (*Config, []sqlcgen.Authority, string, error) {
	rootCert, err := parseCertPEM(offlineRootPEM)
	if err != nil {
		return nil, nil, "", fmt.Errorf("ca: offline root cert: %w", err)
	}
	rootRow := sqlcgen.Authority{
		Name:      "root",
		Role:      pki.RoleRoot.String(),
		Issuer:    "root",
		Algorithm: certAlgorithmName(rootCert),
		IsOffline: 1,
		CertPem:   encodeCertPEM(rootCert.Raw),
		Serial:    pki.SerialHex(rootCert.SerialNumber),
		NotBefore: rootCert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:  rootCert.NotAfter.UTC().Format(time.RFC3339),
		CreatedAt: now.Format(time.RFC3339),
	}
	if err := e.q.InsertAuthority(ctx, authorityInsertParams(&rootRow)); err != nil {
		return nil, nil, "", err
	}
	if err := e.recordCertificateLocked(ctx, rootCert, "root", pki.RoleRoot.String(), "", ""); err != nil {
		return nil, nil, "", err
	}
	issKey, err := cfg.Algorithms.CA.Generate()
	if err != nil {
		return nil, nil, "", err
	}
	issKeyPEM, err := e.ks.WrapWith(issKey, pw)
	if err != nil {
		return nil, nil, "", err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   cfg.Organization + " Issuing CA",
			Organization: []string{cfg.Organization},
		},
	}, issKey)
	if err != nil {
		return nil, nil, "", err
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	issRow := sqlcgen.Authority{
		Name:      "issuing",
		Role:      pki.RoleIssuing.String(),
		Issuer:    "root",
		Algorithm: cfg.Algorithms.CA.String(),
		IsOffline: 0,
		KeyPem:    string(issKeyPEM),
		CreatedAt: now.Format(time.RFC3339),
	}
	if err := e.q.InsertAuthority(ctx, authorityInsertParams(&issRow)); err != nil {
		return nil, nil, "", err
	}
	e.cfg = cfg
	if err := e.saveConfigLocked(ctx); err != nil {
		e.cfg = nil
		return nil, nil, "", err
	}
	if err := e.ks.Init(pw); err != nil {
		return nil, nil, "", err
	}
	e.authorities = map[string]*loadedAuthority{
		"root":    {row: rootRow, cert: rootCert},
		"issuing": {row: issRow, signer: issKey},
	}
	e.unlocked = true
	e.auditLocked(ctx, actor, "pki.init", "pki", "offline-root", cfg.Organization)
	return cfg, []sqlcgen.Authority{rootRow, issRow}, csrPEM, nil
}

func (e *Engine) initOnlineLocked(ctx context.Context, cfg *Config, actor string, pw []byte, now time.Time) (*Config, []sqlcgen.Authority, string, error) {
	// Online Root CA
	rootKey, err := cfg.Algorithms.CA.Generate()
	if err != nil {
		return nil, nil, "", err
	}
	rootTmpl, err := cfg.RootTemplate("root", now)
	if err != nil {
		return nil, nil, "", err
	}
	rootCert, err := pki.SignCertificate(rootTmpl, rootTmpl, rootKey.Public(), rootKey)
	if err != nil {
		return nil, nil, "", err
	}
	rootLA, err := e.storeAuthorityLocked(ctx, "root", pki.RoleRoot, "root", cfg.Algorithms.CA, rootCert, rootKey, pw, now)
	if err != nil {
		return nil, nil, "", err
	}

	// Issuing CA
	issKey, err := cfg.Algorithms.CA.Generate()
	if err != nil {
		return nil, nil, "", err
	}
	issTmpl := cfg.IssuingTemplate("issuing", "root", now)
	issCert, err := pki.SignCertificate(issTmpl, rootCert, issKey.Public(), rootKey)
	if err != nil {
		return nil, nil, "", err
	}
	issLA, err := e.storeAuthorityLocked(ctx, "issuing", pki.RoleIssuing, "root", cfg.Algorithms.CA, issCert, issKey, pw, now)
	if err != nil {
		return nil, nil, "", err
	}

	// Content Signing Certificate
	csKey, err := cfg.Algorithms.CA.Generate()
	if err != nil {
		return nil, nil, "", err
	}
	csTmpl := cfg.ContentSigningTemplate("content-signing", "issuing", now)
	csCert, err := pki.SignCertificate(csTmpl, issCert, csKey.Public(), issKey)
	if err != nil {
		return nil, nil, "", err
	}
	csLA, err := e.storeAuthorityLocked(ctx, "content-signing", pki.RoleContentSigning, "issuing", cfg.Algorithms.CA, csCert, csKey, pw, now)
	if err != nil {
		return nil, nil, "", err
	}

	// Delegated OCSP Responder
	ocspName := "ocsp-issuing-" + now.Format("20060102150405")
	ocspKey, err := cfg.Algorithms.CA.Generate()
	if err != nil {
		return nil, nil, "", err
	}
	ocspTmpl, err := cfg.OCSPResponderTemplate(ocspName, "issuing", now)
	if err != nil {
		return nil, nil, "", err
	}
	ocspCert, err := pki.SignCertificate(ocspTmpl, issCert, ocspKey.Public(), issKey)
	if err != nil {
		return nil, nil, "", err
	}
	ocspLA, err := e.storeAuthorityLocked(ctx, ocspName, pki.RoleOCSPResponder, "issuing", cfg.Algorithms.CA, ocspCert, ocspKey, pw, now)
	if err != nil {
		return nil, nil, "", err
	}
	cfg.OCSPResponders["issuing"] = ocspName

	e.cfg = cfg
	if err := e.ks.Init(pw); err != nil {
		return nil, nil, "", err
	}
	e.authorities = map[string]*loadedAuthority{
		"root":            rootLA,
		"issuing":         issLA,
		"content-signing": csLA,
		ocspName:          ocspLA,
	}
	e.unlocked = true
	if err := e.saveConfigLocked(ctx); err != nil {
		return nil, nil, "", err
	}

	// Emit initial CRLs for root and issuing.
	if err := e.regenerateAllCRLsLocked(ctx, now); err != nil {
		return nil, nil, "", err
	}
	e.auditLocked(ctx, actor, "pki.init", "pki", "online", cfg.Organization)
	return cfg, []sqlcgen.Authority{rootLA.row, issLA.row, csLA.row, ocspLA.row}, "", nil
}

// CreateIssuingCA creates a new subordinate Issuing CA under rootName.
func (e *Engine) CreateIssuingCA(ctx context.Context, name, rootName, algStr string, makeDefault bool, actor string) (sqlcgen.Authority, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return sqlcgen.Authority{}, errors.New("ca: name is required")
	}
	if rootName == "" {
		rootName = "root"
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.requireUnlockedLocked(); err != nil {
		return sqlcgen.Authority{}, err
	}
	if _, exists := e.authorities[name]; exists {
		return sqlcgen.Authority{}, fmt.Errorf("ca: authority %q already exists", name)
	}
	root, ok := e.authorities[rootName]
	if !ok || root.cert == nil {
		return sqlcgen.Authority{}, fmt.Errorf("ca: root %q not found", rootName)
	}
	if root.row.IsOffline != 0 || root.signer == nil {
		return sqlcgen.Authority{}, pki.ErrOfflineAuthority
	}
	alg := parseAlgorithmOrDefault(algStr, e.cfg.Algorithms.CA)
	key, err := alg.Generate()
	if err != nil {
		return sqlcgen.Authority{}, err
	}
	now := e.now()
	tmpl := e.cfg.IssuingTemplate(name, rootName, now)
	cert, err := pki.SignCertificate(tmpl, root.cert, key.Public(), root.signer)
	if err != nil {
		return sqlcgen.Authority{}, err
	}
	la, err := e.storeAuthorityLocked(ctx, name, pki.RoleIssuing, rootName, alg, cert, key, nil, now)
	if err != nil {
		return sqlcgen.Authority{}, err
	}
	e.authorities[name] = la
	if makeDefault {
		e.cfg.IssuingCA = name
		if err := e.saveConfigLocked(ctx); err != nil {
			return sqlcgen.Authority{}, err
		}
	}
	_ = e.buildCRLLocked(ctx, la, false, now)
	e.auditLocked(ctx, actor, "ca.create", "authority", name, "issuer="+rootName)
	return la.row, nil
}

// SignOfflineCSR signs an Issuing CA CSR using the online Root CA.
func (e *Engine) SignOfflineCSR(ctx context.Context, csrPEM, role string, validityDays int32, actor string) (certPEM, serial string, err error) {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return "", "", errors.New("ca: invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", "", fmt.Errorf("ca: parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return "", "", fmt.Errorf("ca: invalid CSR signature: %w", err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.requireUnlockedLocked(); err != nil {
		return "", "", err
	}
	root := e.authorities["root"]
	if root == nil || root.signer == nil || root.cert == nil {
		return "", "", pki.ErrOfflineAuthority
	}
	now := e.now()
	name := csr.Subject.CommonName
	if name == "" {
		name = "issuing"
	}
	tmpl := e.cfg.IssuingTemplate(name, "root", now)
	tmpl.Subject = csr.Subject
	if validityDays > 0 {
		tmpl.NotAfter = now.AddDate(0, 0, int(validityDays))
	}
	if role != "" && role != "issuing" {
		return "", "", fmt.Errorf("ca: unsupported offline CSR role %q", role)
	}
	cert, err := pki.SignCertificate(tmpl, root.cert, csr.PublicKey, root.signer)
	if err != nil {
		return "", "", err
	}
	if err := e.recordCertificateLocked(ctx, cert, "root", pki.RoleIssuing.String(), "", ""); err != nil {
		return "", "", err
	}
	serial = pki.SerialHex(cert.SerialNumber)
	e.auditLocked(ctx, actor, "ca.sign_offline_csr", "certificate", serial, cert.Subject.String())
	return encodeCertPEM(cert.Raw), serial, nil
}

// ImportIssuingCert imports an offline-signed certificate for a pending Issuing
// CA, verifies it matches the stored private key and chains to its issuer root,
// and bootstraps the Content Signing certificate, delegated OCSP responder, and
// initial Issuing CA CRL.
func (e *Engine) ImportIssuingCert(ctx context.Context, name, certPEM, actor string) (issuing sqlcgen.Authority, created []sqlcgen.Authority, err error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "issuing"
	}
	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return sqlcgen.Authority{}, nil, fmt.Errorf("ca: parse issuing cert: %w", err)
	}
	if !cert.IsCA {
		return sqlcgen.Authority{}, nil, errors.New("ca: imported certificate must have basicConstraints CA=true")
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.requireUnlockedLocked(); err != nil {
		return sqlcgen.Authority{}, nil, err
	}
	la, ok := e.authorities[name]
	if !ok || la.signer == nil {
		return sqlcgen.Authority{}, nil, fmt.Errorf("ca: issuing authority %q not found or has no private key", name)
	}
	if err := verifyCertMatchesKeyAndIssuer(cert, la.signer.Public(), e.authorities[la.row.Issuer]); err != nil {
		return sqlcgen.Authority{}, nil, err
	}

	now := e.now()
	pemStr := encodeCertPEM(cert.Raw)
	serial := pki.SerialHex(cert.SerialNumber)
	notBefore := cert.NotBefore.UTC().Format(time.RFC3339)
	notAfter := cert.NotAfter.UTC().Format(time.RFC3339)
	if err := e.q.UpdateAuthorityCert(ctx, sqlcgen.UpdateAuthorityCertParams{
		CertPem:   pemStr,
		Serial:    serial,
		NotBefore: notBefore,
		NotAfter:  notAfter,
		Name:      name,
	}); err != nil {
		return sqlcgen.Authority{}, nil, err
	}
	if err := e.recordCertificateLocked(ctx, cert, la.row.Issuer, la.row.Role, "", ""); err != nil {
		return sqlcgen.Authority{}, nil, err
	}
	la.cert = cert
	la.row.CertPem = pemStr
	la.row.Serial = serial
	la.row.NotBefore = notBefore
	la.row.NotAfter = notAfter

	created, err = e.bootstrapIssuingDependentsLocked(ctx, la, now)
	if err != nil {
		return sqlcgen.Authority{}, nil, err
	}
	if err := e.buildCRLLocked(ctx, la, false, now); err != nil {
		return sqlcgen.Authority{}, nil, err
	}
	e.auditLocked(ctx, actor, "ca.import_issuing_cert", "authority", name, "serial="+serial)
	return la.row, created, nil
}

func verifyCertMatchesKeyAndIssuer(cert *x509.Certificate, pub crypto.PublicKey, issuer *loadedAuthority) error {
	wantSPKI, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("ca: marshal stored public key: %w", err)
	}
	gotSPKI, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return fmt.Errorf("ca: marshal cert public key: %w", err)
	}
	if !bytes.Equal(wantSPKI, gotSPKI) {
		return errors.New("ca: imported certificate public key does not match stored issuing CA key")
	}
	if issuer == nil || issuer.cert == nil {
		return errors.New("ca: issuer root certificate not found")
	}
	if err := cert.CheckSignatureFrom(issuer.cert); err != nil {
		return fmt.Errorf("ca: certificate is not signed by %s: %w", issuer.row.Name, err)
	}
	return nil
}

func (e *Engine) bootstrapIssuingDependentsLocked(ctx context.Context, la *loadedAuthority, now time.Time) ([]sqlcgen.Authority, error) {
	var created []sqlcgen.Authority
	csName := e.cfg.ContentSigning
	if csName == "" {
		csName = "content-signing"
		e.cfg.ContentSigning = csName
	}
	if _, exists := e.authorities[csName]; !exists {
		csKey, err := e.cfg.Algorithms.CA.Generate()
		if err != nil {
			return nil, err
		}
		csTmpl := e.cfg.ContentSigningTemplate(csName, la.row.Name, now)
		csCert, err := pki.SignCertificate(csTmpl, la.cert, csKey.Public(), la.signer)
		if err != nil {
			return nil, err
		}
		csLA, err := e.storeAuthorityLocked(ctx, csName, pki.RoleContentSigning, la.row.Name, e.cfg.Algorithms.CA, csCert, csKey, nil, now)
		if err != nil {
			return nil, err
		}
		e.authorities[csName] = csLA
		created = append(created, csLA.row)
	}
	if e.cfg.OCSPResponders == nil {
		e.cfg.OCSPResponders = map[string]string{}
	}
	if _, exists := e.cfg.OCSPResponders[la.row.Name]; !exists {
		ocspRow, err := e.rotateOCSPLocked(ctx, la.row.Name, now, "system")
		if err != nil {
			return nil, err
		}
		created = append(created, ocspRow)
	}
	return created, nil
}

// ListAuthorities returns all authorities ordered by creation time.
func (e *Engine) ListAuthorities(ctx context.Context) ([]sqlcgen.Authority, error) {
	return e.q.ListAuthorities(ctx)
}

// ExportBundle exports a CA certificate (or full PKCS#7 bundle) as PEM or p7c.
func (e *Engine) ExportBundle(ctx context.Context, caName, format string) (data []byte, filename, contentType string, err error) {
	rows, err := e.q.ListAuthorities(ctx)
	if err != nil {
		return nil, "", "", err
	}
	var target *x509.Certificate
	var issued []*x509.Certificate
	for i := range rows {
		r := &rows[i]
		if strings.TrimSpace(r.CertPem) == "" {
			continue
		}
		c, err := parseCertPEM(r.CertPem)
		if err != nil {
			continue
		}
		if r.Name == caName {
			target = c
		}
		if r.Issuer == caName && r.Name != caName && (r.Role == pki.RoleIssuing.String() || r.Role == pki.RoleRoot.String()) {
			issued = append(issued, c)
		}
	}
	if target == nil {
		return nil, "", "", ErrNotFound
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "p7c":
		der, err := cms.CertificatesOnly(target)
		if err != nil {
			return nil, "", "", err
		}
		return der, caName + ".p7c", "application/pkcs7-mime", nil
	case "issued-p7c":
		der, err := cms.CertificatesOnly(issued...)
		if err != nil {
			return nil, "", "", err
		}
		return der, pki.IssuedBundleName(caName), "application/pkcs7-mime", nil
	case "cer", "der":
		return target.Raw, caName + ".cer", "application/pkix-cert", nil
	default:
		return []byte(encodeCertPEM(target.Raw)), caName + ".pem", "application/x-pem-file", nil
	}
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
	// Rotate OCSP responders expiring within 15 days.
	for issuer, respName := range e.cfg.OCSPResponders {
		la, ok := e.authorities[respName]
		if !ok || la.cert == nil || la.cert.NotAfter.Sub(now) < 15*24*time.Hour {
			if _, err := e.rotateOCSPLocked(ctx, issuer, now, "scheduler"); err != nil {
				return err
			}
		}
	}
	// Re-sign CRLs past 2/3 of their validity window.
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
	// Drop stale pending enrollment artifacts.
	for k, p := range e.pending {
		if now.After(p.expires) {
			delete(e.pending, k)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Cardholders
// ---------------------------------------------------------------------------

// CreateCardholder creates a new cardholder record with a fresh v4 UUID.
func (e *Engine) CreateCardholder(ctx context.Context, p *sqlcgen.InsertCardholderParams, actor string) (sqlcgen.Cardholder, error) {
	if strings.TrimSpace(p.Name) == "" {
		return sqlcgen.Cardholder{}, errors.New("ca: name is required")
	}
	now := e.now().Format(time.RFC3339)
	p.ID = uuid.NewV4().String()
	p.CardholderUuid = uuid.NewV4().String()
	p.CreatedAt = now
	p.UpdatedAt = now
	if err := e.q.InsertCardholder(ctx, *p); err != nil {
		return sqlcgen.Cardholder{}, err
	}
	e.audit(ctx, actor, "cardholder.create", "cardholder", p.ID, p.Name)
	return e.q.GetCardholder(ctx, p.ID)
}

// UpdateCardholder updates mutable cardholder attributes.
func (e *Engine) UpdateCardholder(ctx context.Context, p *sqlcgen.UpdateCardholderParams, actor string) (sqlcgen.Cardholder, error) {
	if strings.TrimSpace(p.Name) == "" {
		return sqlcgen.Cardholder{}, errors.New("ca: name is required")
	}
	p.UpdatedAt = e.now().Format(time.RFC3339)
	if err := e.q.UpdateCardholder(ctx, *p); err != nil {
		return sqlcgen.Cardholder{}, err
	}
	e.audit(ctx, actor, "cardholder.update", "cardholder", p.ID, p.Name)
	return e.q.GetCardholder(ctx, p.ID)
}

// SetFacialImage stores a portrait image (JPEG/PNG/JP2) for a cardholder.
func (e *Engine) SetFacialImage(ctx context.Context, id string, data []byte, mime, actor string) error {
	if len(data) > 10<<20 {
		return errors.New("ca: facial image exceeds 10 MiB limit")
	}
	if err := e.q.UpdateCardholderFacial(ctx, sqlcgen.UpdateCardholderFacialParams{
		FacialImage: data,
		FacialMime:  mime,
		UpdatedAt:   e.now().Format(time.RFC3339),
		ID:          id,
	}); err != nil {
		return err
	}
	e.audit(ctx, actor, "cardholder.set_facial", "cardholder", id, fmt.Sprintf("%d bytes", len(data)))
	return nil
}

// DeleteCardholder removes a cardholder record.
func (e *Engine) DeleteCardholder(ctx context.Context, id, actor string) error {
	if err := e.q.DeleteCardholder(ctx, id); err != nil {
		return err
	}
	e.audit(ctx, actor, "cardholder.delete", "cardholder", id, "")
	return nil
}

// ---------------------------------------------------------------------------
// Cards
// ---------------------------------------------------------------------------

// CreateCard allocates a pending PIV card with a fresh CardUUID and FASC-N.
func (e *Engine) CreateCard(ctx context.Context, cardholderID, label string, validityDays, maxObjSize int32, actor string) (sqlcgen.Card, error) {
	cfg, err := e.Config()
	if err != nil {
		return sqlcgen.Card{}, err
	}
	holder, err := e.q.GetCardholder(ctx, cardholderID)
	if err != nil {
		return sqlcgen.Card{}, ErrNotFound
	}
	now := e.now()
	days := cfg.Validity.Card
	if validityDays > 0 {
		days = int(validityDays)
	}
	if days > 6*365 {
		days = 6 * 365
	}
	cardUUID := uuid.NewV4()
	cf := &pki.CardholderFile{
		Name:           holder.Name,
		Email:          holder.Email,
		UPN:            holder.Upn,
		CardUUID:       cardUUID.String(),
		CardholderUUID: holder.CardholderUuid,
		Expiry:         now.AddDate(0, 0, days).Format(time.DateOnly),
	}
	if cfg.Profile == pki.ProfilePIV {
		// Derive a 6-digit random credential number.
		var b [4]byte
		_, _ = rand.Read(b[:])
		n := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) % 1_000_000
		cf.FASCN.CredentialNumber = fmt.Sprintf("%06d", n)
	}
	ch, err := cfg.NewCardholder(cf, now)
	if err != nil {
		return sqlcgen.Card{}, err
	}
	fascnBytes, err := ch.FASCN.MarshalBinary()
	if err != nil {
		return sqlcgen.Card{}, err
	}
	nowStr := now.Format(time.RFC3339)
	params := sqlcgen.InsertCardParams{
		CardUuid:      cardUUID.String(),
		CardholderID:  holder.ID,
		FascnHex:      hex.EncodeToString(fascnBytes),
		Label:         strings.TrimSpace(label),
		Status:        "pending",
		ExpiresAt:     ch.Expiry.Format(time.RFC3339),
		MaxObjectSize: int64(maxObjSize),
		CreatedAt:     nowStr,
		UpdatedAt:     nowStr,
	}
	if err := e.q.InsertCard(ctx, params); err != nil {
		return sqlcgen.Card{}, err
	}
	e.audit(ctx, actor, "card.create", "card", params.CardUuid, "holder="+holder.Name)
	return e.q.GetCard(ctx, params.CardUuid)
}

// RevokeCard revokes a card and all its active certificates, then regenerates CRLs.
func (e *Engine) RevokeCard(ctx context.Context, cardUUID string, reason int32, actor string) error {
	now := e.now()
	nowStr := now.Format(time.RFC3339)
	if err := e.q.RevokeCertificatesByCard(ctx, sqlcgen.RevokeCertificatesByCardParams{
		RevokedAt:        sql.NullString{String: nowStr, Valid: true},
		RevocationReason: sql.NullInt64{Int64: int64(reason), Valid: true},
		CardUuid:         cardUUID,
	}); err != nil {
		return err
	}
	if err := e.q.UpdateCardStatus(ctx, sqlcgen.UpdateCardStatusParams{
		Status:    "revoked",
		UpdatedAt: nowStr,
		CardUuid:  cardUUID,
	}); err != nil {
		return err
	}
	e.mu.Lock()
	if e.unlocked {
		_ = e.regenerateAllCRLsLocked(ctx, now)
	}
	e.mu.Unlock()
	e.audit(ctx, actor, "card.revoke", "card", cardUUID, fmt.Sprintf("reason=%d", reason))
	return nil
}

// DeleteCard deletes a card record.
func (e *Engine) DeleteCard(ctx context.Context, cardUUID, actor string) error {
	if err := e.q.DeleteCard(ctx, cardUUID); err != nil {
		return err
	}
	e.audit(ctx, actor, "card.delete", "card", cardUUID, "")
	return nil
}

// ---------------------------------------------------------------------------
// Audit & internal helpers
// ---------------------------------------------------------------------------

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
	return e.q.InsertCertificate(ctx, sqlcgen.InsertCertificateParams{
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
	})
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

func certAlgorithmName(c *x509.Certificate) string {
	return c.SignatureAlgorithm.String()
}

func parseAlgorithmOrDefault(s string, def pki.Algorithm) pki.Algorithm {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "p256", "eccp256":
		return pki.ECCP256
	case "p384", "eccp384":
		return pki.ECCP384
	case "rsa2048":
		return pki.RSA2048
	case "rsa3072":
		return pki.RSA3072
	default:
		return def
	}
}

func parseSlot(s string) (piv.Slot, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "9a":
		return piv.SlotAuthentication, nil
	case "9c":
		return piv.SlotSignature, nil
	case "9d":
		return piv.SlotKeyManagement, nil
	case "9e":
		return piv.SlotCardAuthentication, nil
	default:
		return 0, fmt.Errorf("ca: unsupported PIV slot %q", s)
	}
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
