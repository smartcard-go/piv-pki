// Package public serves unauthenticated plain-HTTP PKI distribution endpoints:
//   - /<ca>.crl         (full DER CRL)
//   - /<ca>-delta.crl   (delta DER CRL)
//   - /<ca>.p7c         (AIA PKCS#7 certs-only bundle)
//   - /<ca>-issued.p7c  (SIA PKCS#7 certs-only bundle)
//   - /<ca>.cer         (DER CA certificate)
//   - /<ca>.pem         (PEM CA certificate)
//   - /ocsp             (RFC 6960 OCSP responder, POST and GET)
package public

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/smartcard-go/piv-pki/internal/ca"
	"golang.org/x/crypto/ocsp"
)

// NewHandler returns an http.Handler serving CRLs, AIA/SIA bundles, CA certs,
// and OCSP requests. It strips any path prefix from the configured BaseURL so
// URLs like http://pki.example.com/pki/issuing.crl work out of the box.
func NewHandler(engine *ca.Engine) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if cfg, err := engine.Config(); err == nil && cfg.BaseURL != "" {
			if u, err := url.Parse(cfg.BaseURL); err == nil && u.Path != "" && u.Path != "/" {
				prefix := strings.TrimRight(u.Path, "/")
				if strings.HasPrefix(p, prefix+"/") {
					p = strings.TrimPrefix(p, prefix)
				}
			}
		}
		p = strings.TrimPrefix(p, "/")

		// OCSP
		if p == "ocsp" || strings.HasPrefix(p, "ocsp/") {
			handleOCSP(w, r, engine, strings.TrimPrefix(p, "ocsp/"))
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if p == "" || p == "healthz" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("ok\n"))
			return
		}

		// CRLs
		if strings.HasSuffix(p, "-delta.crl") {
			name := strings.TrimSuffix(p, "-delta.crl")
			serveCRL(w, r, engine, name, true)
			return
		}
		if strings.HasSuffix(p, ".crl") {
			name := strings.TrimSuffix(p, ".crl")
			serveCRL(w, r, engine, name, false)
			return
		}

		// Bundles & certificates
		var name, format string
		switch {
		case strings.HasSuffix(p, "-issued.p7c"):
			name = strings.TrimSuffix(p, "-issued.p7c")
			format = "issued-p7c"
		case strings.HasSuffix(p, ".p7c"):
			name = strings.TrimSuffix(p, ".p7c")
			format = "p7c"
		case strings.HasSuffix(p, ".cer"):
			name = strings.TrimSuffix(p, ".cer")
			format = "cer"
		case strings.HasSuffix(p, ".pem"):
			name = strings.TrimSuffix(p, ".pem")
			format = "pem"
		default:
			http.NotFound(w, r)
			return
		}
		data, filename, ct, err := engine.ExportBundle(r.Context(), name, format)
		if err != nil {
			if errors.Is(err, ca.ErrNotFound) {
				http.NotFound(w, r)
				return
			}
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Disposition", "inline; filename=\""+filename+"\"")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(data)
	})
}

func serveCRL(w http.ResponseWriter, r *http.Request, engine *ca.Engine, name string, delta bool) {
	crl, err := engine.LatestCRL(r.Context(), name, delta)
	if err != nil {
		if errors.Is(err, ca.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(crl.Der)
}

func handleOCSP(w http.ResponseWriter, r *http.Request, engine *ca.Engine, encoded string) {
	var reqDER []byte
	var err error
	switch r.Method {
	case http.MethodPost:
		reqDER, err = io.ReadAll(io.LimitReader(r.Body, 64<<10))
	case http.MethodGet:
		if encoded == "" {
			writeOCSP(w, ocsp.MalformedRequestErrorResponse)
			return
		}
		unesc, uerr := url.PathUnescape(encoded)
		if uerr != nil {
			writeOCSP(w, ocsp.MalformedRequestErrorResponse)
			return
		}
		reqDER, err = base64.StdEncoding.DecodeString(unesc)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err != nil || len(reqDER) == 0 {
		writeOCSP(w, ocsp.MalformedRequestErrorResponse)
		return
	}
	resp, err := engine.AnswerOCSP(r.Context(), reqDER)
	if err != nil {
		writeOCSP(w, ocsp.InternalErrorErrorResponse)
		return
	}
	writeOCSP(w, resp)
}

func writeOCSP(w http.ResponseWriter, resp []byte) {
	w.Header().Set("Content-Type", "application/ocsp-response")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(resp)
}
