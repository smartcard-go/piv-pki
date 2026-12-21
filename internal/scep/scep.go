// Package scep implements an RFC 8894 Simple Certificate Enrollment Protocol
// (SCEP) HTTP endpoint (/scep) powered by github.com/smallstep/scep, supporting
// GetCACaps, GetCACert, and challenge-password authenticated PKIOperation
// (both full CMS PKIMessage envelopes and direct PKCS#10 CSRs).
package scep

import (
	"context"
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"strings"

	smallstepscep "github.com/smallstep/scep"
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
	RACert            *x509.Certificate
	RAKey             crypto.PrivateKey
}

// Handler serves RFC 8894 SCEP operations at /scep.
type Handler struct {
	ca           CA
	challenge    string
	validityDays int32
	certKind     string
	raCert       *x509.Certificate
	raKey        crypto.PrivateKey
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
		raCert:       opts.RACert,
		raKey:        opts.RAKey,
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
	raw, err := readSCEPBody(r)
	if err != nil || len(raw) == 0 {
		http.Error(w, "invalid SCEP PKIOperation payload", http.StatusBadRequest)
		return
	}

	// Attempt full RFC 8894 CMS PKIMessage first via github.com/smallstep/scep.
	if msg, pErr := smallstepscep.ParsePKIMessage(raw); pErr == nil {
		h.handleCMSPKIMessage(w, r, msg)
		return
	}

	// Fallback: direct PKCS#10 CSR (DER or PEM) with challengePassword attribute.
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
	cert, err := h.issueCert(r.Context(), csr)
	if err != nil {
		http.Error(w, "certificate issuance failed: "+err.Error(), http.StatusBadRequest)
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

func (h *Handler) handleCMSPKIMessage(w http.ResponseWriter, r *http.Request, msg *smallstepscep.PKIMessage) {
	if h.raCert == nil || h.raKey == nil {
		http.Error(w, "CMS SCEP envelope requires RA cert and key", http.StatusNotImplemented)
		return
	}
	if err := msg.DecryptPKIEnvelope(h.raCert, h.raKey); err != nil {
		http.Error(w, "decrypt SCEP envelope: "+err.Error(), http.StatusBadRequest)
		return
	}
	if msg.CSRReqMessage == nil || msg.CSR == nil {
		http.Error(w, "SCEP message missing CSR", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(msg.ChallengePassword), []byte(h.challenge)) != 1 {
		if failResp, fErr := msg.Fail(h.raCert, h.raKey, smallstepscep.BadRequest); fErr == nil {
			w.Header().Set("Content-Type", "application/x-pki-message")
			_, _ = w.Write(failResp.Raw)
			return
		}
		http.Error(w, "invalid SCEP challengePassword", http.StatusUnauthorized)
		return
	}
	cert, err := h.issueCert(r.Context(), msg.CSR)
	if err != nil {
		http.Error(w, "certificate issuance failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := msg.Success(h.raCert, h.raKey, cert)
	if err != nil {
		http.Error(w, "build SCEP CertRep: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-pki-message")
	_, _ = w.Write(resp.Raw)
}

func (h *Handler) issueCert(ctx context.Context, csr *x509.CertificateRequest) (*x509.Certificate, error) {
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})
	issued, err := h.ca.IssueCSR(ctx, string(csrPEM), h.certKind, h.validityDays, "scep")
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode([]byte(issued.CertPem))
	if blk == nil {
		return nil, errors.New("empty certificate PEM")
	}
	return x509.ParseCertificate(blk.Bytes)
}

func readSCEPBody(r *http.Request) ([]byte, error) {
	switch r.Method {
	case http.MethodPost:
		return io.ReadAll(io.LimitReader(r.Body, 1<<20))
	case http.MethodGet:
		return base64.StdEncoding.DecodeString(r.URL.Query().Get("message"))
	default:
		return nil, errors.New("method not allowed")
	}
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
