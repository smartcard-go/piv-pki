// Package est implements an RFC 7030 Enrollment over Secure Transport (EST)
// HTTP handler mounted under /.well-known/est/.
package est

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/smartcard-go/cms"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

const (
	maxCSRBody      = 64 << 10
	mimePKCS7Certs  = "application/pkcs7-mime; smime-type=certs-only"
	defaultValidity = 90
)

// CA is the minimal CA engine boundary consumed by the EST server.
type CA interface {
	ListAuthorities(ctx context.Context) ([]sqlcgen.Authority, error)
	IssueACMECertDER(ctx context.Context, csrDER []byte, dnsNames []string, ipAddrs []net.IP, notBefore, notAfter time.Time, actor string) ([][]byte, string, error)
	Queries() sqlcgen.Querier
}

// Options configures the RFC 7030 EST server.
type Options struct {
	ValidityDays int // default 90
}

// NewHandler returns an http.Handler serving RFC 7030 EST endpoints under
// /.well-known/est/.
func NewHandler(engine CA, authMgr auth.Authenticator, opts Options) http.Handler {
	if opts.ValidityDays <= 0 {
		opts.ValidityDays = defaultValidity
	}
	s := &server{
		ca:           engine,
		auth:         authMgr,
		validityDays: opts.ValidityDays,
		mux:          http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /.well-known/est/cacerts", s.handleCACerts)
	s.mux.HandleFunc("POST /.well-known/est/simpleenroll", s.handleEnroll(false))
	s.mux.HandleFunc("POST /.well-known/est/simplereenroll", s.handleEnroll(true))
	return s
}

type server struct {
	ca           CA
	auth         auth.Authenticator
	validityDays int
	mux          *http.ServeMux
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	s.mux.ServeHTTP(w, r)
}

func (s *server) handleCACerts(w http.ResponseWriter, r *http.Request) {
	auths, err := s.ca.ListAuthorities(r.Context())
	if err != nil {
		http.Error(w, "CA authorities unavailable", http.StatusServiceUnavailable)
		return
	}
	var certs []*x509.Certificate
	for i := range auths {
		if auths[i].Role != "root" && auths[i].Role != "issuing" {
			continue
		}
		if c := parsePEMCert(auths[i].CertPem); c != nil {
			certs = append(certs, c)
		}
	}
	if len(certs) == 0 {
		http.Error(w, "PKI not initialized", http.StatusServiceUnavailable)
		return
	}
	p7, err := cms.CertificatesOnly(certs...)
	if err != nil {
		http.Error(w, "encode PKCS#7 bundle failed", http.StatusInternalServerError)
		return
	}
	writeBase64PKCS7(w, p7)
}

func (s *server) handleEnroll(reenroll bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, clientCert, ok := s.authenticate(r.Context(), r, reenroll)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="piv-pki EST"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxCSRBody))
		if err != nil {
			http.Error(w, "read CSR failed", http.StatusBadRequest)
			return
		}
		csrDER, err := decodeCSR(raw)
		if err != nil {
			http.Error(w, "invalid PKCS#10 CSR: "+err.Error(), http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil || csr.CheckSignature() != nil {
			http.Error(w, "invalid CSR signature", http.StatusBadRequest)
			return
		}
		if clientCert != nil {
			if err := verifyReenrollSANSubset(csr, clientCert); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
		}
		now := time.Now().UTC()
		chainDER, _, err := s.ca.IssueACMECertDER(
			r.Context(),
			csrDER,
			csr.DNSNames,
			csr.IPAddresses,
			now.Add(-5*time.Minute),
			now.AddDate(0, 0, s.validityDays),
			"est:"+actor,
		)
		if err != nil {
			http.Error(w, "issue certificate failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		leaf, err := x509.ParseCertificate(chainDER[0])
		if err != nil {
			http.Error(w, "parse issued cert failed", http.StatusInternalServerError)
			return
		}
		p7, err := cms.CertificatesOnly(leaf)
		if err != nil {
			http.Error(w, "encode PKCS#7 failed", http.StatusInternalServerError)
			return
		}
		writeBase64PKCS7(w, p7)
	}
}

func (s *server) authenticate(ctx context.Context, r *http.Request, allowClientCert bool) (actor string, clientCert *x509.Certificate, ok bool) {
	// 1. Standard Bearer API token, admin session, or admin mTLS via auth.Authenticator.
	if subj, role, authed := s.auth.AuthenticateWithRole(ctx, r); authed && role == auth.RoleAdmin {
		return subj, nil, true
	}
	// 2. HTTP Basic Auth where password (or username) is a Bearer API token.
	if user, pass, hasBasic := r.BasicAuth(); hasBasic {
		tok := strings.TrimSpace(pass)
		if tok == "" {
			tok = strings.TrimSpace(user)
		}
		if tok != "" {
			clone := r.Clone(ctx)
			clone.Header = r.Header.Clone()
			clone.Header.Set("Authorization", "Bearer "+tok)
			if subj, role, authed := s.auth.AuthenticateWithRole(ctx, clone); authed && role == auth.RoleAdmin {
				return subj, nil, true
			}
		}
	}
	// 3. For simplereenroll, accept a valid non-revoked client cert chained to our Root CA.
	if allowClientCert && r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		if subj, authed := s.verifyClientCert(ctx, r.TLS.PeerCertificates); authed {
			return subj, r.TLS.PeerCertificates[0], true
		}
	}
	return "", nil, false
}

func (s *server) verifyClientCert(ctx context.Context, peers []*x509.Certificate) (string, bool) {
	auths, err := s.ca.ListAuthorities(ctx)
	if err != nil {
		return "", false
	}
	roots := x509.NewCertPool()
	inters := x509.NewCertPool()
	for i := range auths {
		c := parsePEMCert(auths[i].CertPem)
		if c == nil {
			continue
		}
		switch auths[i].Role {
		case "root":
			roots.AddCert(c)
		case "issuing":
			inters.AddCert(c)
		}
	}
	for _, p := range peers[1:] {
		inters.AddCert(p)
	}
	if _, err := peers[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return "", false
	}
	// Verify the certificate is known to this CA and has NOT been revoked.
	serial := pki.SerialHex(peers[0].SerialNumber)
	rec, err := s.ca.Queries().GetCertificate(ctx, serial)
	if err != nil || rec.RevokedAt.Valid {
		return "", false
	}
	return peers[0].Subject.CommonName, true
}

func verifyReenrollSANSubset(csr *x509.CertificateRequest, clientCert *x509.Certificate) error {
	allowedDNS := make(map[string]bool, len(clientCert.DNSNames))
	for _, d := range clientCert.DNSNames {
		allowedDNS[strings.ToLower(d)] = true
	}
	for _, d := range csr.DNSNames {
		if !allowedDNS[strings.ToLower(d)] {
			return errors.New("simplereenroll CSR DNS name is not present in authenticating client certificate")
		}
	}
	for _, ip := range csr.IPAddresses {
		matched := false
		for _, allowed := range clientCert.IPAddresses {
			if allowed.Equal(ip) {
				matched = true
				break
			}
		}
		if !matched {
			return errors.New("simplereenroll CSR IP address is not present in authenticating client certificate")
		}
	}
	return nil
}

func decodeCSR(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty body")
	}
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		blk, _ := pem.Decode(trimmed)
		if blk == nil {
			return nil, errors.New("malformed PEM")
		}
		return blk.Bytes, nil
	}
	// Strip whitespace/newlines from base64-encoded RFC 7030 body.
	cleaned := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, string(trimmed))
	if der, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return der, nil
	}
	// Fall back to raw DER.
	return trimmed, nil
}

func parsePEMCert(pemStr string) *x509.Certificate {
	blk, _ := pem.Decode([]byte(pemStr))
	if blk == nil {
		return nil
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil
	}
	return c
}

func writeBase64PKCS7(w http.ResponseWriter, der []byte) {
	w.Header().Set("Content-Type", mimePKCS7Certs)
	w.Header().Set("Content-Transfer-Encoding", "base64")
	w.WriteHeader(http.StatusOK)
	encoded := base64.StdEncoding.EncodeToString(der)
	for i := 0; i < len(encoded); i += 64 {
		end := min(i+64, len(encoded))
		_, _ = w.Write([]byte(encoded[i:end] + "\n")) //nolint:gosec // base64-encoded PKCS#7 DER served as application/pkcs7-mime
	}
}
