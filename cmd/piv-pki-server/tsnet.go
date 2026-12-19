package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"

	"tailscale.com/tsnet"
)

func (c *serverConfig) resolvedTSNetDir() string {
	if strings.TrimSpace(c.tsnetStateDir) != "" {
		return c.tsnetStateDir
	}
	if c.dbPath == ":memory:" {
		return filepath.Join(os.TempDir(), "piv-pki-tsnet-"+c.tsnetHostname)
	}
	return filepath.Join(filepath.Dir(c.dbPath), "tsnet")
}

func startTSNet(ctx context.Context, cfg *serverConfig, log *slog.Logger) (ln net.Listener, fqdn string, closeFn func() error, err error) {
	stateDir := cfg.resolvedTSNetDir()
	if mkErr := os.MkdirAll(stateDir, 0o700); mkErr != nil {
		return nil, "", nil, fmt.Errorf("tsnet: mkdir %s: %w", stateDir, mkErr)
	}
	authKey := strings.TrimSpace(cfg.tsnetAuthKey)
	if authKey == "" {
		authKey = strings.TrimSpace(os.Getenv("TS_AUTHKEY"))
	}

	tsSrv := &tsnet.Server{
		Hostname:  strings.TrimSpace(cfg.tsnetHostname),
		Dir:       stateDir,
		AuthKey:   authKey,
		Ephemeral: cfg.tsnetEphemeral,
		UserLogf: func(format string, args ...any) {
			log.InfoContext(ctx, fmt.Sprintf(format, args...), "component", "tsnet")
		},
	}

	st, err := tsSrv.Up(ctx)
	if err != nil {
		_ = tsSrv.Close()
		return nil, "", nil, fmt.Errorf("tsnet: up: %w", err)
	}
	if st != nil && st.Self != nil {
		fqdn = strings.TrimSuffix(st.Self.DNSName, ".")
	}

	switch {
	case cfg.tsnetFunnel:
		ln, err = tsSrv.ListenFunnel("tcp", ":443")
	case cfg.tsnetTLS:
		ln, err = tsSrv.ListenTLS("tcp", ":443")
	default:
		ln, err = tsSrv.Listen("tcp", ":80")
	}
	if err != nil {
		_ = tsSrv.Close()
		return nil, "", nil, fmt.Errorf("tsnet: listen: %w", err)
	}
	return ln, fqdn, tsSrv.Close, nil
}
