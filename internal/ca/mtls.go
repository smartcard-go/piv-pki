package ca

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"strings"
)

// VerifyMTLSClientCert verifies that peer is an active, non-revoked client
// authentication certificate (such as a PIV 9A or tls-client cert) issued by
// this CA. On success it returns the cardholder email (or CN) and the
// "cardholder" role; auth.Manager upgrades to "admin" when the SHA-256
// fingerprint is also listed in --mtls-allow.
func (e *Engine) VerifyMTLSClientCert(ctx context.Context, peer *x509.Certificate) (subject, role string, ok bool) {
	if peer == nil {
		return "", "", false
	}
	now := e.now()
	if now.Before(peer.NotBefore) || now.After(peer.NotAfter) {
		return "", "", false
	}
	sum := sha256.Sum256(peer.Raw)
	fp := strings.ToUpper(hex.EncodeToString(sum[:]))
	rec, err := e.q.GetCertificateByFingerprint(ctx, fp)
	if err != nil || rec.RevokedAt.Valid {
		return "", "", false
	}
	// Verify cryptographic chain against loaded CA authorities.
	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	e.mu.RLock()
	for _, a := range e.authorities {
		if a.cert == nil {
			continue
		}
		if a.row.Issuer == "" || a.row.Issuer == a.row.Name {
			roots.AddCert(a.cert)
		} else {
			intermediates.AddCert(a.cert)
		}
	}
	e.mu.RUnlock()

	if _, err := peer.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return "", "", false
	}

	if rec.CardUuid != "" {
		if card, err := e.q.GetCard(ctx, rec.CardUuid); err == nil {
			if holder, err := e.q.GetCardholder(ctx, card.CardholderID); err == nil && holder.Email != "" {
				return holder.Email, "cardholder", true
			}
		}
	}
	if len(peer.EmailAddresses) > 0 && peer.EmailAddresses[0] != "" {
		return peer.EmailAddresses[0], "cardholder", true
	}
	if peer.Subject.CommonName != "" {
		return "mtls:" + peer.Subject.CommonName, "cardholder", true
	}
	return "mtls:" + fp[:12], "cardholder", true
}
