package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"tailscale.com/tsnet"

	"github.com/smartcard-go/piv-pki/internal/tlsconfig"
)

type tsnetInstance struct {
	ln         net.Listener
	fqdn       string
	httpClient *http.Client
	close      func() error
}

func (c *serverConfig) resolvedTSNetDir() string {
	if strings.TrimSpace(c.adminTailscaleState) != "" {
		return c.adminTailscaleState
	}
	if c.dbPath == ":memory:" {
		return filepath.Join(os.TempDir(), "piv-pki-tsnet-"+c.adminTailscale)
	}
	return filepath.Join(filepath.Dir(c.dbPath), "tsnet")
}

func startTSNet(ctx context.Context, cfg *serverConfig, log *slog.Logger) (*tsnetInstance, error) {
	stateDir := cfg.resolvedTSNetDir()
	if mkErr := os.MkdirAll(stateDir, 0o700); mkErr != nil {
		return nil, fmt.Errorf("tsnet: mkdir %s: %w", stateDir, mkErr)
	}
	authKey := strings.TrimSpace(cfg.adminTailscaleAuthKey)
	if authKey == "" {
		authKey = strings.TrimSpace(os.Getenv("TS_AUTHKEY"))
	}

	tsSrv := &tsnet.Server{
		Hostname:  strings.TrimSpace(cfg.adminTailscale),
		Dir:       stateDir,
		AuthKey:   authKey,
		Ephemeral: cfg.adminTailscaleEphem,
		UserLogf: func(format string, args ...any) {
			log.InfoContext(ctx, fmt.Sprintf(format, args...), "component", "tsnet")
		},
	}

	st, err := tsSrv.Up(ctx)
	if err != nil {
		_ = tsSrv.Close()
		return nil, fmt.Errorf("tsnet: up: %w", err)
	}
	lc, err := tsSrv.LocalClient()
	if err != nil {
		_ = tsSrv.Close()
		return nil, fmt.Errorf("tsnet: local client: %w", err)
	}

	var fqdn string
	if st != nil && st.Self != nil {
		fqdn = strings.TrimSuffix(st.Self.DNSName, ".")
	}

	var ln net.Listener
	switch {
	case cfg.adminTailscaleFunnel:
		ln, err = tsSrv.ListenFunnel("tcp", ":443")
	case cfg.adminTailscaleTLS:
		ln, err = tsSrv.Listen("tcp", ":443")
		if err == nil {
			// Use our TLS 1.3 + Go 1.27.5 PQC server config backed by Tailscale's
			// automatic certificate provisioning (lc.GetCertificate).
			tlsCfg := tlsconfig.Server(tls.RequestClientCert)
			tlsCfg.GetCertificate = lc.GetCertificate
			ln = tls.NewListener(ln, tlsCfg)
		}
	default:
		ln, err = tsSrv.Listen("tcp", ":80")
	}
	if err != nil {
		_ = tsSrv.Close()
		return nil, fmt.Errorf("tsnet: listen: %w", err)
	}
	return &tsnetInstance{
		ln:         ln,
		fqdn:       fqdn,
		httpClient: tsSrv.HTTPClient(),
		close:      tsSrv.Close,
	}, nil
}

func isTailnetURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if strings.HasSuffix(host, ".ts.net") {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		cgnat := netip.MustParsePrefix("100.64.0.0/10")
		return cgnat.Contains(ip.Unmap())
	}
	return false
}
