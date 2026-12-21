// Package scep implements an RFC 8894 Simple Certificate Enrollment Protocol
// (SCEP) HTTP endpoint (/scep) supporting GetCACaps, GetCACert, and
// challenge-password authenticated PKIOperation enrollment.
package scep

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/smartcard-go/cms"

	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

var oidChallengePassword = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}

// CA is the narrow CA engine surface required by the SCEP handler.
type CA interface {
	ExportBundle(ctx context.Context, caName, format string) (data []byte, filename, contentType string, err error)
	IssueCSR(ctx context.Context, csrPEM, kind string, validityDays int32, actor string) (sqlcgen.Certificate, error)
}

// Options configures the SCEP endpoint.
type Options struct {
	ChallengePassword string // required challengePassword attribute in PKCS#10 CSR
	ValidityDays      int    // default 90
	CertKind          string // default "tls-client"
}

// Handler serves RFC 8894 SCEP operations at /scep.
type Handler struct {
	ca           CA
	challenge    string
	validityDays int32
	certKind     string
}

// NewHandler constructs a SCEP HTTP handler.
func NewHandler(caEngine CA, opts Options) *Handler {
	days := opts.ValidityDays
	if days <= 0 {
		days = 90
	}
	kind := strings.TrimSpace(opts.CertKind)
	if kind == "" {
		kind = "tls-client"
	}
	return &Handler{
		ca:           caEngine,
		challenge:    opts.ChallengePassword,
		validityDays: int32(days),
		certKind:     kind,
	}
}

// ServeHTTP dispatches SCEP ?operation=... requests.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	op := r.URL.Query().Get("operation")
	switch op {
	case "GetCACaps":
		h.handleGetCACaps(w)
	case "GetCACert":
		h.handleGetCACert(w, r)
	case "PKIOperation":
		h.handlePKIOperation(w, r)
	default:
		http.Error(w, "unsupported SCEP operation", http.StatusBadRequest)
	}
}

func (*Handler) handleGetCACaps(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("POSTPKIOperation\nSCEPStandard\nSHA-256\nAES\n"))
}

func (h *Handler) handleGetCACert(w http.ResponseWriter, r *http.Request) {
	caName := strings.TrimSpace(r.URL.Query().Get("message"))
	if caName == "" {
		caName = "issuing"
	}
	der, _, _, err := h.ca.ExportBundle(r.Context(), caName, "cer")
	if err != nil {
		http.Error(w, "CA certificate unavailable", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	_, _ = w.Write(der) //nolint:gosec // DER-encoded CA certificate with X-Content-Type-Options: nosniff
}

func (h *Handler) handlePKIOperation(w http.ResponseWriter, r *http.Request) {
	if h.challenge == "" {
		http.Error(w, "SCEP enrollment requires --scep-challenge to be configured", http.StatusForbidden)
		return
	}
	var raw []byte
	var err error
	switch r.Method {
	case http.MethodPost:
		raw, err = io.ReadAll(io.LimitReader(r.Body, 1<<20))
	case http.MethodGet:
		msg := r.URL.Query().Get("message")
		raw, err = base64.StdEncoding.DecodeString(msg)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err != nil || len(raw) == 0 {
		http.Error(w, "invalid SCEP PKIOperation payload", http.StatusBadRequest)
		return
	}

	csr, err := parseCSRFromPayload(raw)
	if err != nil {
		http.Error(w, "invalid CSR: "+err.Error(), http.StatusBadRequest)
		return
	}
	gotChallenge, err := extractChallengePassword(csr)
	if err != nil || subtle.ConstantTimeCompare([]byte(gotChallenge), []byte(h.challenge)) != 1 {
		http.Error(w, "invalid SCEP challengePassword", http.StatusUnauthorized)
		return
	}

	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})
	issued, err := h.ca.IssueCSR(r.Context(), string(csrPEM), h.certKind, h.validityDays, "scep")
	if err != nil {
		http.Error(w, "certificate issuance failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	blk, _ := pem.Decode([]byte(issued.CertPem))
	if blk == nil {
		http.Error(w, "internal error encoding certificate", http.StatusInternalServerError)
		return
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		http.Error(w, "internal error parsing certificate", http.StatusInternalServerError)
		return
	}
	p7, err := cms.CertificatesOnly(cert)
	if err != nil {
		http.Error(w, "internal error building PKCS#7 response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-pki-message")
	_, _ = w.Write(p7)
}

func parseCSRFromPayload(raw []byte) (*x509.CertificateRequest, error) {
	if blk, _ := pem.Decode(raw); blk != nil {
		return x509.ParseCertificateRequest(blk.Bytes)
	}
	return x509.ParseCertificateRequest(raw)
}

type csrAttr struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

func extractChallengePassword(csr *x509.CertificateRequest) (string, error) {
	var rawCSR struct {
		Info struct {
			Version    int
			Subject    asn1.RawValue
			PublicKey  asn1.RawValue
			Attributes []csrAttr `asn1:"tag:0"`
		}
		SigAlg asn1.RawValue
		Sig    asn1.BitString
	}
	if _, err := asn1.Unmarshal(csr.Raw, &rawCSR); err != nil {
		return "", err
	}
	for _, attr := range rawCSR.Info.Attributes {
		if !attr.Type.Equal(oidChallengePassword) {
			continue
		}
		var val string
		if _, err := asn1.Unmarshal(attr.Values.Bytes, &val); err == nil {
			return val, nil
		}
	}
	return "", errors.New("missing challengePassword attribute")
}
