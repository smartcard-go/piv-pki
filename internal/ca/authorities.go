package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/smartcard-go/cms"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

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
		Algorithm: rootCert.SignatureAlgorithm.String(),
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
	csrPEM, err := createIssuingCSRPEM(cfg.Organization, issKey)
	if err != nil {
		return nil, nil, "", err
	}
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

func createIssuingCSRPEM(org string, key crypto.Signer) (string, error) {
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   org + " Issuing CA",
			Organization: []string{org},
		},
	}, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})), nil
}

func (e *Engine) initOnlineLocked(ctx context.Context, cfg *Config, actor string, pw []byte, now time.Time) (*Config, []sqlcgen.Authority, string, error) {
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
	alg := pki.ParseAlgorithm(algStr, e.cfg.Algorithms.CA)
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

// ExportBundle exports a CA certificate, PKCS#7 bundle, or pending CSR ("csr").
func (e *Engine) ExportBundle(ctx context.Context, caName, format string) (data []byte, filename, contentType string, err error) {
	if strings.EqualFold(strings.TrimSpace(format), "csr") {
		return e.exportAuthorityCSR(caName)
	}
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
	case "mobileconfig":
		org := ""
		if cfg, cErr := e.Config(); cErr == nil && cfg != nil {
			org = cfg.Organization
		}
		mc, err := BuildAppleMobileConfig(caName, org, target, issued...)
		if err != nil {
			return nil, "", "", err
		}
		return mc, caName + ".mobileconfig", "application/x-apple-aspen-config", nil
	default:
		return []byte(encodeCertPEM(target.Raw)), caName + ".pem", "application/x-pem-file", nil
	}
}

func (e *Engine) exportAuthorityCSR(caName string) (data []byte, filename, contentType string, err error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if err := e.requireUnlockedLocked(); err != nil {
		return nil, "", "", err
	}
	la, ok := e.authorities[caName]
	if !ok || la.signer == nil {
		return nil, "", "", ErrNotFound
	}
	csrPEM, err := createIssuingCSRPEM(e.cfg.Organization, la.signer)
	if err != nil {
		return nil, "", "", err
	}
	return []byte(csrPEM), caName + ".csr.pem", "application/pkcs10", nil
}
