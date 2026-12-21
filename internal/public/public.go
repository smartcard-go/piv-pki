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
	"context"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
	"golang.org/x/crypto/ocsp"

	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

// Source is the read-only CA boundary needed by the public HTTP endpoint.
type Source interface {
	Config() (*ca.Config, error)
	LatestCRL(ctx context.Context, issuerName string, delta bool) (sqlcgen.Crl, error)
	ExportBundle(ctx context.Context, caName, format string) ([]byte, string, string, error)
	AnswerOCSP(ctx context.Context, reqDER []byte) ([]byte, error)
}

// NewHandler returns an http.Handler serving CRLs, AIA/SIA bundles, CA certs,
// Apple .mobileconfig profiles, QR codes, and OCSP requests.
func NewHandler(src Source) http.Handler {
	ocspSem := make(chan struct{}, 8)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		p := strings.TrimPrefix(stripBasePath(src, r.URL.Path), "/")

		if p == "ocsp" || strings.HasPrefix(p, "ocsp/") {
			release, ok := acquireOCSP(r.Context(), ocspSem)
			if !ok {
				writeOCSP(w, ocsp.TryLaterErrorResponse)
				return
			}
			defer release()
			handleOCSP(w, r, src, strings.TrimPrefix(p, "ocsp/"))
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if target, ok := strings.CutPrefix(p, "qr/"); ok && target != "" {
			serveQR(w, r, src, target)
			return
		}
		if p == "ssh/revoked_keys" {
			if src2, ok := src.(interface {
				SSHRevokedKeys(ctx context.Context) ([]byte, error)
			}); ok {
				data, err := src2.SSHRevokedKeys(r.Context())
				if err != nil {
					http.Error(w, "revoked keys unavailable", http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				_, _ = w.Write(data)
				return
			}
			http.NotFound(w, r)
			return
		}
		if p == "ssh/user-ca.pub" || p == "ssh/host-ca.pub" || p == "ssh/known_hosts" {
			servePublicSSHCA(w, r, src, p)
			return
		}
		servePublicGet(w, r, src, p)
	})
}

func servePublicSSHCA(w http.ResponseWriter, r *http.Request, src Source, p string) {
	sshSrc, ok := src.(interface {
		ListSSHAuthorities(ctx context.Context) ([]sqlcgen.SshAuthority, error)
	})
	if !ok {
		http.NotFound(w, r)
		return
	}
	auths, err := sshSrc.ListSSHAuthorities(r.Context())
	if err != nil {
		http.Error(w, "ssh authorities unavailable", http.StatusInternalServerError)
		return
	}
	wantRole := "user"
	if p == "ssh/host-ca.pub" || p == "ssh/known_hosts" {
		wantRole = "host"
	}
	for i := range auths {
		if auths[i].Role != wantRole {
			continue
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		if p == "ssh/known_hosts" {
			_, _ = w.Write([]byte("@cert-authority * " + auths[i].PublicKey + "\n"))
		} else {
			_, _ = w.Write([]byte(auths[i].PublicKey + "\n"))
		}
		return
	}
	http.NotFound(w, r)
}

func serveQR(w http.ResponseWriter, r *http.Request, src Source, target string) {
	if strings.Contains(target, "..") || len(target) > 128 {
		http.Error(w, "invalid QR target", http.StatusBadRequest)
		return
	}
	var targetURL string
	if cfg, err := src.Config(); err == nil && cfg != nil && cfg.BaseURL != "" {
		targetURL = strings.TrimRight(cfg.BaseURL, "/") + "/" + strings.TrimLeft(target, "/")
	} else {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		targetURL = scheme + "://" + r.Host + "/" + strings.TrimLeft(target, "/")
	}
	png, err := qrcode.Encode(targetURL, qrcode.Medium, 256)
	if err != nil {
		http.Error(w, "failed to encode QR code", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(png) //nolint:gosec // G705: PNG QR code bytes with image/png + nosniff
}

func stripBasePath(src Source, p string) string {
	cfg, err := src.Config()
	if err != nil || cfg.BaseURL == "" {
		return p
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Path == "" || u.Path == "/" {
		return p
	}
	prefix := strings.TrimRight(u.Path, "/")
	if strings.HasPrefix(p, prefix+"/") {
		return strings.TrimPrefix(p, prefix)
	}
	return p
}

func acquireOCSP(ctx context.Context, sem chan struct{}) (func(), bool) {
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, true
	case <-ctx.Done():
		return nil, false
	case <-time.After(2 * time.Second):
		return nil, false
	}
}

func servePublicGet(w http.ResponseWriter, r *http.Request, src Source, p string) {
	if p == "" || p == "healthz" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	if name, ok := strings.CutSuffix(p, "-delta.crl"); ok {
		serveCRL(w, r, src, name, true)
		return
	}
	if name, ok := strings.CutSuffix(p, ".crl"); ok {
		serveCRL(w, r, src, name, false)
		return
	}
	name, format, ok := parseBundlePath(p)
	if !ok {
		http.NotFound(w, r)
		return
	}
	data, filename, ct, err := src.ExportBundle(r.Context(), name, format)
	if err != nil {
		if errors.Is(err, ca.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", ct)
	if cd := mime.FormatMediaType("inline", map[string]string{"filename": filename}); cd != "" {
		w.Header().Set("Content-Disposition", cd)
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(data) //nolint:gosec // binary/PEM CA certificate with X-Content-Type-Options: nosniff
}

func parseBundlePath(p string) (name, format string, ok bool) {
	switch {
	case strings.HasSuffix(p, "-issued.p7c"):
		return strings.TrimSuffix(p, "-issued.p7c"), "issued-p7c", true
	case strings.HasSuffix(p, ".p7c"):
		return strings.TrimSuffix(p, ".p7c"), "p7c", true
	case strings.HasSuffix(p, ".cer"):
		return strings.TrimSuffix(p, ".cer"), "cer", true
	case strings.HasSuffix(p, ".pem"):
		return strings.TrimSuffix(p, ".pem"), "pem", true
	case strings.HasSuffix(p, ".mobileconfig"):
		return strings.TrimSuffix(p, ".mobileconfig"), "mobileconfig", true
	default:
		return "", "", false
	}
}

func serveCRL(w http.ResponseWriter, r *http.Request, src Source, name string, delta bool) {
	crl, err := src.LatestCRL(r.Context(), name, delta)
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

func handleOCSP(w http.ResponseWriter, r *http.Request, src Source, encoded string) {
	var reqDER []byte
	var err error
	switch r.Method {
	case http.MethodPost:
		reqDER, err = io.ReadAll(io.LimitReader(r.Body, 64<<10))
	case http.MethodGet:
		if encoded == "" || len(encoded) > 96<<10 {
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
	resp, err := src.AnswerOCSP(r.Context(), reqDER)
	if err != nil {
		writeOCSP(w, ocsp.InternalErrorErrorResponse)
		return
	}
	writeOCSP(w, resp)
}

func writeOCSP(w http.ResponseWriter, resp []byte) {
	w.Header().Set("Content-Type", "application/ocsp-response")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(resp) //nolint:gosec // DER-encoded OCSP response with X-Content-Type-Options: nosniff
}
