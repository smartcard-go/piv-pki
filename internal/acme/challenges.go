package acme

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// oidACMEIdentifier is RFC 8737 id-pe-acmeIdentifier (1.3.6.1.5.5.7.1.31).
var oidACMEIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

// Validator performs ACME challenge verification.
type Validator interface {
	ValidateHTTP01(ctx context.Context, host, token, keyAuth string) error
	ValidateTLSALPN01(ctx context.Context, host, keyAuth string) error
	ValidateDNS01(ctx context.Context, domain, keyAuth string) error
}

// NetValidator performs real network http-01, tls-alpn-01, and dns-01 validation.
type NetValidator struct {
	HTTPPort int           // default 80
	TLSPort  int           // default 443
	Timeout  time.Duration // default 10s
	Resolver *net.Resolver // default net.DefaultResolver
	// DialHost optionally overrides the TCP dial target (used in loopback tests).
	DialHost string
}

func (v *NetValidator) timeout() time.Duration {
	if v.Timeout > 0 {
		return v.Timeout
	}
	return 10 * time.Second
}

func (v *NetValidator) ValidateHTTP01(ctx context.Context, host, token, keyAuth string) error {
	port := v.HTTPPort
	if port <= 0 {
		port = 80
	}
	target := host
	if v.DialHost != "" {
		target = v.DialHost
	}
	addr := net.JoinHostPort(target, strconv.Itoa(port))
	urlStr := "http://" + addr + "/.well-known/acme-challenge/" + token
	ctx, cancel := context.WithTimeout(ctx, v.timeout())
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, http.NoBody) //nolint:gosec // RFC 8555 http-01 validation intentionally connects to applicant host
	if err != nil {
		return err
	}
	req.Host = host
	client := &http.Client{
		Timeout: v.timeout(),
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
	resp, err := client.Do(req) //nolint:gosec // RFC 8555 http-01 validation intentionally connects to applicant host
	if err != nil {
		return fmt.Errorf("http-01 fetch %s: %w", addr, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("http-01 status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(body)) != keyAuth {
		return errors.New("http-01 key authorization mismatch")
	}
	return nil
}

func (v *NetValidator) ValidateTLSALPN01(ctx context.Context, host, keyAuth string) error {
	port := v.TLSPort
	if port <= 0 {
		port = 443
	}
	target := host
	if v.DialHost != "" {
		target = v.DialHost
	}
	addr := net.JoinHostPort(target, strconv.Itoa(port))
	ctx, cancel := context.WithTimeout(ctx, v.timeout())
	defer cancel()

	dialer := &tls.Dialer{
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         host,
			NextProtos:         []string{"acme-tls/1"},
			InsecureSkipVerify: true, //nolint:gosec // RFC 8737 tls-alpn-01 uses self-signed validation cert
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("tls-alpn-01 dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return errors.New("tls-alpn-01: expected TLS connection")
	}
	st := tlsConn.ConnectionState()
	if st.NegotiatedProtocol != "acme-tls/1" {
		return fmt.Errorf("tls-alpn-01 negotiated protocol %q, want acme-tls/1", st.NegotiatedProtocol)
	}
	if len(st.PeerCertificates) == 0 {
		return errors.New("tls-alpn-01: no peer certificate")
	}
	leaf := st.PeerCertificates[0]
	if !slices.ContainsFunc(leaf.DNSNames, func(s string) bool { return strings.EqualFold(s, host) }) {
		return fmt.Errorf("tls-alpn-01: cert SAN does not match %q", host)
	}
	wantSum := sha256.Sum256([]byte(keyAuth))
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oidACMEIdentifier) {
			continue
		}
		if !ext.Critical {
			return errors.New("tls-alpn-01: acmeIdentifier extension must be critical")
		}
		var got []byte
		if _, err := asn1.Unmarshal(ext.Value, &got); err != nil {
			return fmt.Errorf("tls-alpn-01: decode acmeIdentifier: %w", err)
		}
		if !bytes.Equal(got, wantSum[:]) {
			return errors.New("tls-alpn-01: acmeIdentifier digest mismatch")
		}
		return nil
	}
	return errors.New("tls-alpn-01: missing id-pe-acmeIdentifier extension")
}

func (v *NetValidator) ValidateDNS01(ctx context.Context, domain, keyAuth string) error {
	res := v.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	ctx, cancel := context.WithTimeout(ctx, v.timeout())
	defer cancel()

	sum := sha256.Sum256([]byte(keyAuth))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	records, err := res.LookupTXT(ctx, "_acme-challenge."+strings.TrimPrefix(domain, "*."))
	if err != nil {
		return fmt.Errorf("dns-01 lookup: %w", err)
	}
	if slices.Contains(records, want) {
		return nil
	}
	return errors.New("dns-01 TXT record does not match expected digest")
}
