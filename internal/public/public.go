// Package public serves unauthenticated plain-HTTP PKI distribution endpoints:
//   - /<ca>.crl         (full DER CRL)
//   - /<ca>-delta.crl   (delta DER CRL)
//   - /<ca>.p7c         (AIA PKCS#7 certs-only bundle)
//   - /<ca>-issued.p7c  (SIA PKCS#7 certs-only bundle)
//   - /<ca>.cer         (DER CA certificate)
//   - /<ca>.pem         (PEM CA certificate)
//   - /ocsp             (RFC 6960 OCSP responder, POST and GET)
//
// Unless Options.Minimal is set, it also serves convenience endpoints:
//   - /<ca>.mobileconfig (Apple trust profile)
//   - /qr/<artifact>     (allowlisted PNG QR code for CA trust artifacts)
//   - /ssh/user-ca.pub, /ssh/host-ca.pub, /ssh/known_hosts, /ssh/revoked_keys
package public

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	"github.com/smartcard-go/piv-pki/internal/cache"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

// Source is the read-only CA boundary needed by the public HTTP endpoint.
type Source interface {
	Config() (*ca.Config, error)
	LatestCRL(ctx context.Context, issuerName string, delta bool) (sqlcgen.Crl, error)
	ExportBundle(ctx context.Context, caName, format string) ([]byte, string, string, error)
	AnswerOCSP(ctx context.Context, reqDER []byte) ([]byte, error)
}

// SSHSource is an optional extension of Source for serving OpenSSH CA public
// keys, known_hosts, and revoked key lists.
type SSHSource interface {
	SSHRevokedKeys(ctx context.Context) ([]byte, error)
	ListSSHAuthorities(ctx context.Context) ([]sqlcgen.SshAuthority, error)
}

// Options configures the public PKI distribution handler.
type Options struct {
	// Minimal restricts the public surface strictly to RFC 5280 endpoints
	// (CRL, AIA, CA certs, OCSP, /healthz, /readyz) and disables /qr/*, /ssh/*,
	// and .mobileconfig. Recommended for internet-facing servers.
	Minimal bool
	// ReadyCheck is an optional readiness probe invoked by GET /readyz
	// (e.g. SQLite ping + CA unlock check). Nil defaults to 200 ok.
	ReadyCheck func(ctx context.Context) error
	// Cache is an optional Cache backend (e.g. Memory or Redis) for signed OCSP
	// responses. Nil defaults to a bounded in-memory LRU cache.
	Cache cache.Cache
}

// Handler serves public PKI distribution endpoints and exposes
// InvalidateOCSPCache for immediate OCSP cache purging on revocation.
type Handler struct {
	src     Source
	opts    Options
	ocspSem chan struct{}
	cache   *ocspCache
}

// NewHandler returns a Handler serving public PKI distribution endpoints
// with default options.
func NewHandler(src Source) *Handler {
	return NewHandlerWithOptions(src, Options{})
}

// NewHandlerWithOptions returns a Handler serving public PKI distribution
// endpoints with bounded OCSP response caching, ETag support, and strict headers.
func NewHandlerWithOptions(src Source, opts Options) *Handler {
	return &Handler{
		src:     src,
		opts:    opts,
		ocspSem: make(chan struct{}, 8),
		cache:   newOCSPCache(opts.Cache),
	}
}

// InvalidateOCSPCache immediately evicts all cached OCSP responses (called on
// certificate or card revocation so /ocsp never serves a stale "good" status).
func (h *Handler) InvalidateOCSPCache() {
	h.cache.purge(context.Background())
}

// ServeHTTP dispatches public PKI HTTP requests.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setPublicSecurityHeaders(w)
	p := strings.TrimPrefix(stripBasePath(h.src, r.URL.Path), "/")

	if p == "ocsp" || strings.HasPrefix(p, "ocsp/") {
		release, ok := acquireOCSP(r.Context(), h.ocspSem)
		if !ok {
			writeOCSP(w, ocsp.TryLaterErrorResponse)
			return
		}
		defer release()
		handleOCSP(w, r, h.src, h.cache, strings.TrimPrefix(p, "ocsp/"))
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if p == "readyz" {
		serveReadyz(w, r, h.opts.ReadyCheck)
		return
	}
	if !h.opts.Minimal {
		if target, ok := strings.CutPrefix(p, "qr/"); ok && target != "" {
			serveQR(w, r, h.src, target)
			return
		}
		if p == "ssh/revoked_keys" {
			serveSSHRevokedKeys(w, r, h.src)
			return
		}
		if p == "ssh/user-ca.pub" || p == "ssh/host-ca.pub" || p == "ssh/known_hosts" {
			servePublicSSHCA(w, r, h.src, p)
			return
		}
	}
	servePublicGet(w, r, h.src, p, h.opts.Minimal)
}

func serveReadyz(w http.ResponseWriter, r *http.Request, check func(context.Context) error) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if check != nil {
		if err := check(r.Context()); err != nil {
			http.Error(w, "not ready: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
	}
	_, _ = w.Write([]byte("ready\n"))
}

func setPublicSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'")
}

func writeWithETag(w http.ResponseWriter, r *http.Request, data []byte) {
	sum := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	w.Header().Set("ETag", etag)
	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(data) //nolint:gosec // G705: signed PKI binary/plain-text artifact with CSP default-src 'none' + nosniff
}

func serveSSHRevokedKeys(w http.ResponseWriter, r *http.Request, src Source) {
	sshSrc, ok := src.(SSHSource)
	if !ok {
		http.NotFound(w, r)
		return
	}
	data, err := sshSrc.SSHRevokedKeys(r.Context())
	if err != nil {
		http.Error(w, "revoked keys unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeWithETag(w, r, data)
}

func servePublicSSHCA(w http.ResponseWriter, r *http.Request, src Source, p string) {
	sshSrc, ok := src.(SSHSource)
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
		var body []byte
		if p == "ssh/known_hosts" {
			body = []byte("@cert-authority * " + auths[i].PublicKey + "\n")
		} else {
			body = []byte(auths[i].PublicKey + "\n")
		}
		writeWithETag(w, r, body)
		return
	}
	http.NotFound(w, r)
}

// serveQR encodes a QR code ONLY for verified, allowlisted public CA trust
// artifacts (e.g. /qr/root.mobileconfig, /qr/root.cer) using the configured
// BaseURL (never trusting an arbitrary r.Host header).
func serveQR(w http.ResponseWriter, r *http.Request, src Source, target string) {
	if strings.Contains(target, "..") || strings.Contains(target, "/") || len(target) > 128 {
		http.Error(w, "invalid QR target", http.StatusBadRequest)
		return
	}
	name, format, ok := parseBundlePath(target)
	if !ok {
		http.NotFound(w, r)
		return
	}
	// Verify the referenced CA artifact actually exists before encoding.
	if _, _, _, err := src.ExportBundle(r.Context(), name, format); err != nil {
		if errors.Is(err, ca.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	cfg, err := src.Config()
	if err != nil || cfg == nil || strings.TrimSpace(cfg.BaseURL) == "" {
		http.Error(w, "PKI base URL not configured", http.StatusNotFound)
		return
	}
	targetURL := strings.TrimRight(cfg.BaseURL, "/") + "/" + target
	png, err := qrcode.Encode(targetURL, qrcode.Medium, 256)
	if err != nil {
		http.Error(w, "failed to encode QR code", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	writeWithETag(w, r, png)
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

func servePublicGet(w http.ResponseWriter, r *http.Request, src Source, p string, minimal bool) {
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
	if !ok || (minimal && format == "mobileconfig") {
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
	writeWithETag(w, r, data)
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
	writeWithETag(w, r, crl.Der)
}

func handleOCSP(w http.ResponseWriter, r *http.Request, src Source, oc *ocspCache, encoded string) {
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
	if cached, ok := oc.get(r.Context(), reqDER); ok {
		w.Header().Set("Cache-Control", "public, max-age=60")
		writeOCSP(w, cached)
		return
	}
	resp, err := src.AnswerOCSP(r.Context(), reqDER)
	if err != nil {
		writeOCSP(w, ocsp.InternalErrorErrorResponse)
		return
	}
	oc.put(r.Context(), reqDER, resp)
	w.Header().Set("Cache-Control", "public, max-age=60")
	writeOCSP(w, resp)
}

func writeOCSP(w http.ResponseWriter, resp []byte) {
	w.Header().Set("Content-Type", "application/ocsp-response")
	_, _ = w.Write(resp) //nolint:gosec // G705: binary DER application/ocsp-response with nosniff + CSP default-src 'none'
}
