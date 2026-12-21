package ca

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"golang.org/x/crypto/ocsp"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
	"github.com/smartcard-go/piv-pki/internal/telemetry"
)

// RotateOCSPResponder generates a fresh delegated OCSP responder certificate
// for issuerName and makes it active.
func (e *Engine) RotateOCSPResponder(ctx context.Context, issuerName, actor string) (sqlcgen.Authority, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.requireUnlockedLocked(); err != nil {
		return sqlcgen.Authority{}, err
	}
	if issuerName == "" {
		issuerName = e.cfg.IssuingCA
	}
	return e.rotateOCSPLocked(ctx, issuerName, e.now(), actor)
}

func (e *Engine) rotateOCSPLocked(ctx context.Context, issuerName string, now time.Time, actor string) (sqlcgen.Authority, error) {
	iss, ok := e.authorities[issuerName]
	if !ok || iss.signer == nil || iss.cert == nil {
		return sqlcgen.Authority{}, ErrNotFound
	}
	name := fmt.Sprintf("ocsp-%s-%s", issuerName, now.UTC().Format("20060102150405"))
	key, err := e.cfg.Algorithms.CA.Generate()
	if err != nil {
		return sqlcgen.Authority{}, err
	}
	tmpl, err := e.cfg.OCSPResponderTemplate(name, issuerName, now)
	if err != nil {
		return sqlcgen.Authority{}, err
	}
	cert, err := pki.SignCertificate(tmpl, iss.cert, key.Public(), iss.signer)
	if err != nil {
		return sqlcgen.Authority{}, err
	}
	la, err := e.storeAuthorityLocked(ctx, name, pki.RoleOCSPResponder, issuerName, e.cfg.Algorithms.CA, cert, key, nil, now)
	if err != nil {
		return sqlcgen.Authority{}, err
	}
	e.authorities[name] = la
	if e.cfg.OCSPResponders == nil {
		e.cfg.OCSPResponders = map[string]string{}
	}
	e.cfg.OCSPResponders[issuerName] = name
	if err := e.saveConfigLocked(ctx); err != nil {
		return sqlcgen.Authority{}, err
	}
	e.auditLocked(ctx, actor, "ocsp.rotate", "authority", name, "issuer="+issuerName)
	return la.row, nil
}

// RegenerateCRLs re-signs full and delta CRLs for all online CA authorities.
func (e *Engine) RegenerateCRLs(ctx context.Context, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.requireUnlockedLocked(); err != nil {
		return err
	}
	if err := e.regenerateAllCRLsLocked(ctx, e.now()); err != nil {
		return err
	}
	e.auditLocked(ctx, actor, "crl.regenerate", "pki", "all", "")
	return nil
}

func (e *Engine) regenerateAllCRLsLocked(ctx context.Context, now time.Time) error {
	for _, la := range e.authorities {
		if la.row.Role != pki.RoleRoot.String() && la.row.Role != pki.RoleIssuing.String() {
			continue
		}
		if la.signer == nil || la.cert == nil {
			continue
		}
		if err := e.buildCRLLocked(ctx, la, false, now); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) buildCRLLocked(ctx context.Context, la *loadedAuthority, delta bool, now time.Time) error {
	revoked, err := e.q.ListRevokedByIssuer(ctx, la.row.Name)
	if err != nil {
		return err
	}
	var baseNum int64
	var since time.Time
	if delta {
		base, err := e.q.GetLatestCRL(ctx, sqlcgen.GetLatestCRLParams{Issuer: la.row.Name, IsDelta: 0})
		if err == nil {
			baseNum = base.CrlNumber
			since, _ = time.Parse(time.RFC3339, base.ThisUpdate)
		} else {
			delta = false
		}
	}
	var entries []x509.RevocationListEntry
	for i := range revoked {
		r := &revoked[i]
		rt, err := time.Parse(time.RFC3339, r.RevokedAt.String)
		if err != nil {
			continue
		}
		if delta && !since.IsZero() && rt.Before(since) {
			continue
		}
		sn, ok := new(big.Int).SetString(r.Serial, 16)
		if !ok {
			continue
		}
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   sn,
			RevocationTime: rt,
			ReasonCode:     int(r.RevocationReason.Int64),
		})
	}
	nextNum := la.row.CrlNumber + 1
	validFor := e.cfg.crlValidity()
	if delta {
		validFor = max(validFor/2, time.Hour)
	}
	der, err := e.cfg.BuildCRL(la.row.Name, la.cert, la.signer, nextNum, baseNum, entries, now, validFor)
	if err != nil {
		return err
	}
	if err := e.q.UpdateAuthorityCRLNumber(ctx, sqlcgen.UpdateAuthorityCRLNumberParams{
		CrlNumber: nextNum,
		Name:      la.row.Name,
	}); err != nil {
		return err
	}
	la.row.CrlNumber = nextNum
	var baseNull sql.NullInt64
	if delta {
		baseNull = sql.NullInt64{Int64: baseNum, Valid: true}
	}
	if err := e.q.InsertCRL(ctx, sqlcgen.InsertCRLParams{
		Issuer:        la.row.Name,
		CrlNumber:     nextNum,
		IsDelta:       boolInt(delta),
		BaseCrlNumber: baseNull,
		Der:           der,
		ThisUpdate:    now.Format(time.RFC3339),
		NextUpdate:    now.Add(validFor).Format(time.RFC3339),
		CreatedAt:     now.Format(time.RFC3339),
	}); err != nil {
		return err
	}
	telemetry.RecordCRLGenerated(ctx, la.row.Name, delta)
	return nil
}

// LatestCRL returns the latest full or delta CRL for issuerName.
func (e *Engine) LatestCRL(ctx context.Context, issuerName string, delta bool) (sqlcgen.Crl, error) {
	c, err := e.q.GetLatestCRL(ctx, sqlcgen.GetLatestCRLParams{
		Issuer:  issuerName,
		IsDelta: boolInt(delta),
	})
	if errors.Is(err, sql.ErrNoRows) {
		return sqlcgen.Crl{}, ErrNotFound
	}
	return c, err
}

// ListCRLs returns the latest full/delta CRL per issuer.
func (e *Engine) ListCRLs(ctx context.Context) ([]sqlcgen.Crl, error) {
	return e.q.ListLatestCRLs(ctx)
}

// AnswerOCSP handles a DER-encoded RFC 6960 OCSP request and returns a DER-encoded response.
func (e *Engine) AnswerOCSP(ctx context.Context, reqDER []byte) ([]byte, error) {
	start := time.Now()
	ctx, span := telemetry.StartSpan(ctx, "ca.answer_ocsp")
	defer span.End()

	req, err := ocsp.ParseRequest(reqDER)
	if err != nil {
		telemetry.RecordOCSPRequest(ctx, "malformed", time.Since(start))
		return ocsp.MalformedRequestErrorResponse, nil
	}
	e.mu.RLock()
	if !e.unlocked || e.cfg == nil {
		e.mu.RUnlock()
		telemetry.RecordOCSPRequest(ctx, "try_later", time.Since(start))
		return ocsp.TryLaterErrorResponse, nil
	}
	var issLA, respLA *loadedAuthority
	for issuerName, respName := range e.cfg.OCSPResponders {
		la := e.authorities[issuerName]
		if la == nil || la.cert == nil {
			continue
		}
		if matchOCSPIssuer(req, la.cert) {
			issLA = la
			respLA = e.authorities[respName]
			break
		}
	}
	e.mu.RUnlock()
	if issLA == nil || respLA == nil || respLA.signer == nil || respLA.cert == nil {
		telemetry.RecordOCSPRequest(ctx, "unauthorized", time.Since(start))
		return ocsp.UnauthorizedErrorResponse, nil
	}

	now := e.now()
	tmpl := ocsp.Response{
		SerialNumber: req.SerialNumber,
		ThisUpdate:   now,
		NextUpdate:   now.Add(pki.DefaultOCSPValidity),
		Certificate:  respLA.cert,
	}
	serial := pki.SerialHex(req.SerialNumber)
	rec, err := e.q.GetCertificate(ctx, serial)
	statusLabel := "good"
	switch {
	case errors.Is(err, sql.ErrNoRows):
		tmpl.Status = ocsp.Unknown
		statusLabel = "unknown"
	case err != nil:
		telemetry.RecordOCSPRequest(ctx, "error", time.Since(start))
		return ocsp.InternalErrorErrorResponse, nil
	case rec.Issuer != issLA.row.Name:
		tmpl.Status = ocsp.Unknown
		statusLabel = "unknown"
	case rec.RevokedAt.Valid:
		tmpl.Status = ocsp.Revoked
		tmpl.RevokedAt, _ = time.Parse(time.RFC3339, rec.RevokedAt.String)
		tmpl.RevocationReason = int(rec.RevocationReason.Int64)
		statusLabel = "revoked"
	default:
		tmpl.Status = ocsp.Good
	}
	span.SetAttributes(attribute.String("ocsp.status", statusLabel), attribute.String("cert.issuer", issLA.row.Name))
	telemetry.RecordOCSPRequest(ctx, statusLabel, time.Since(start))
	return ocsp.CreateResponse(issLA.cert, respLA.cert, tmpl, respLA.signer)
}

// RevokeCertificate revokes a single certificate by serial and updates the delta & full CRL.
func (e *Engine) RevokeCertificate(ctx context.Context, serial string, reason int32, actor string) (sqlcgen.Certificate, error) {
	ctx, span := telemetry.StartSpan(ctx, "ca.revoke_certificate", attribute.String("cert.serial", serial))
	defer span.End()

	serial = strings.ToUpper(strings.TrimSpace(serial))
	rec, err := e.q.GetCertificate(ctx, serial)
	if err != nil {
		return sqlcgen.Certificate{}, ErrNotFound
	}
	now := e.now()
	if err := e.q.RevokeCertificate(ctx, sqlcgen.RevokeCertificateParams{
		RevokedAt:        sql.NullString{String: now.Format(time.RFC3339), Valid: true},
		RevocationReason: sql.NullInt64{Int64: int64(reason), Valid: true},
		Serial:           serial,
	}); err != nil {
		return sqlcgen.Certificate{}, err
	}
	e.mu.Lock()
	if e.unlocked {
		if la := e.authorities[rec.Issuer]; la != nil && la.signer != nil {
			_ = e.buildCRLLocked(ctx, la, true, now)
			_ = e.buildCRLLocked(ctx, la, false, now)
		}
	}
	e.mu.Unlock()
	e.fireOnRevoke()
	telemetry.RecordCertRevoked(ctx, strconv.Itoa(int(reason)))
	e.audit(ctx, actor, "cert.revoke", "certificate", serial, fmt.Sprintf("reason=%d", reason))
	return e.q.GetCertificate(ctx, serial)
}

// IssueCSR signs a general-purpose CSR ("tls-server", "tls-client", or "smime")
// using the default Issuing CA.
func (e *Engine) IssueCSR(ctx context.Context, csrPEM, kind string, validityDays int32, actor string) (sqlcgen.Certificate, error) {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return sqlcgen.Certificate{}, errors.New("ca: invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return sqlcgen.Certificate{}, fmt.Errorf("ca: parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return sqlcgen.Certificate{}, fmt.Errorf("ca: invalid CSR signature: %w", err)
	}
	if err := validatePublicKeyStrength(csr.PublicKey); err != nil {
		return sqlcgen.Certificate{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.requireUnlockedLocked(); err != nil {
		return sqlcgen.Certificate{}, err
	}
	iss := e.authorities[e.cfg.IssuingCA]
	if iss == nil || iss.signer == nil || iss.cert == nil {
		return sqlcgen.Certificate{}, errors.New("ca: issuing CA not available")
	}
	now := e.now()
	days := int(validityDays)
	if days <= 0 {
		days = 397
	}
	if days > 3650 {
		return sqlcgen.Certificate{}, errors.New("ca: validity_days exceeds maximum allowed (3650 days)")
	}
	notAfter := now.AddDate(0, 0, days)
	if notAfter.After(iss.cert.NotAfter) {
		notAfter = iss.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		Subject:               csr.Subject,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		DNSNames:              csr.DNSNames,
		IPAddresses:           csr.IPAddresses,
		EmailAddresses:        csr.EmailAddresses,
		URIs:                  csr.URIs,
	}
	if u := e.cfg.URL(iss.row.Name + ".crl"); u != "" {
		tmpl.CRLDistributionPoints = []string{u}
	}
	if u := e.cfg.URL(iss.row.Name + ".p7c"); u != "" {
		tmpl.IssuingCertificateURL = []string{u}
	}
	if u := e.cfg.URL("ocsp"); u != "" {
		tmpl.OCSPServer = []string{u}
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	switch kind {
	case "tls-server":
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case "tls-client":
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	case "smime":
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}
	case "code-signing":
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	case "vpn-client":
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageIPSECUser}
	case "k8s-node":
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	default:
		return sqlcgen.Certificate{}, fmt.Errorf("ca: unsupported CSR kind %q", kind)
	}
	cert, err := pki.SignCertificate(tmpl, iss.cert, csr.PublicKey, iss.signer)
	if err != nil {
		return sqlcgen.Certificate{}, err
	}
	if err := e.recordCertificateLocked(ctx, cert, iss.row.Name, kind, "", ""); err != nil {
		return sqlcgen.Certificate{}, err
	}
	serial := pki.SerialHex(cert.SerialNumber)
	e.auditLocked(ctx, actor, "cert.issue_csr", "certificate", serial, "kind="+kind)
	return e.q.GetCertificate(ctx, serial)
}

func validatePublicKeyStrength(pub any) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return fmt.Errorf("ca: RSA key size %d bits is below minimum 2048 bits", k.N.BitLen())
		}
		return nil
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			return fmt.Errorf("ca: ECDSA curve %s is below minimum 256 bits", k.Curve.Params().Name)
		}
		return nil
	case ed25519.PublicKey, *mldsa.PublicKey:
		return nil
	default:
		return fmt.Errorf("ca: unsupported public key type %T", pub)
	}
}

// PublicBasePath returns the URL path prefix (ending in "/") for public PKI endpoints.
func (e *Engine) PublicBasePath() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.cfg == nil || e.cfg.BaseURL == "" {
		return "/"
	}
	return "/"
}

func matchOCSPIssuer(req *ocsp.Request, issuer *x509.Certificate) bool {
	if !req.HashAlgorithm.Available() {
		return false
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(issuer.RawSubjectPublicKeyInfo, &spki); err != nil {
		return false
	}
	nh, kh := req.HashAlgorithm.New(), req.HashAlgorithm.New()
	nh.Write(issuer.RawSubject)
	kh.Write(spki.PublicKey.Bytes)
	return bytes.Equal(nh.Sum(nil), req.IssuerNameHash) && bytes.Equal(kh.Sum(nil), req.IssuerKeyHash)
}
