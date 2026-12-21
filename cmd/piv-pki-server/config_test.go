package main

import (
	"testing"

	"github.com/spf13/cobra"
)

func loadTestConfig(t *testing.T, args ...string) (*serverConfig, error) {
	t.Helper()
	cfg := &serverConfig{}
	cmd := &cobra.Command{Use: "piv-pki-server", RunE: func(*cobra.Command, []string) error { return nil }}
	cfg.registerFlags(cmd)
	cmd.SetArgs(args)
	if err := cmd.ParseFlags(args); err != nil {
		return nil, err
	}
	return cfg, cfg.load(cmd)
}

func TestAdminTransportMutualExclusion(t *testing.T) {
	// 1. Default (neither set): local 127.0.0.1:8443
	cfg, err := loadTestConfig(t)
	if err != nil {
		t.Fatalf("default config failed: %v", err)
	}
	if cfg.adminListen != "127.0.0.1:8443" || cfg.adminTailscale != "" {
		t.Fatalf("default = (listen=%q, ts=%q), want (127.0.0.1:8443, empty)", cfg.adminListen, cfg.adminTailscale)
	}

	// 2. Explicit --admin-listen only
	cfg, err = loadTestConfig(t, "--admin-listen", "10.0.0.5:9443")
	if err != nil {
		t.Fatalf("admin-listen config failed: %v", err)
	}
	if cfg.adminListen != "10.0.0.5:9443" || cfg.adminTailscale != "" {
		t.Fatalf("listen = (listen=%q, ts=%q), want (10.0.0.5:9443, empty)", cfg.adminListen, cfg.adminTailscale)
	}

	// 3. Explicit --admin-tailscale only -> NO local admin listener
	cfg, err = loadTestConfig(t, "--admin-tailscale", "pki")
	if err != nil {
		t.Fatalf("admin-tailscale config failed: %v", err)
	}
	if cfg.adminTailscale != "pki" || cfg.adminListen != "" {
		t.Fatalf("tailscale = (listen=%q, ts=%q), want (empty, pki)", cfg.adminListen, cfg.adminTailscale)
	}

	// 4. Both --admin-listen and --admin-tailscale -> MUST fail
	if _, err := loadTestConfig(t, "--admin-listen", "127.0.0.1:8443", "--admin-tailscale", "pki"); err == nil {
		t.Fatal("expected error when both --admin-listen and --admin-tailscale are specified")
	}
}
