// Command piv-pki-server runs the personal/homelab PIV Certification Authority
// server: ConnectRPC v2 API, embedded SvelteKit web UI, plain-HTTP CRL/AIA/OCSP
// distribution endpoint, and background maintenance scheduler.
//
// It has no PC/SC dependency and is safe to run headless in a container or VM.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/awnumar/memguard"
	"github.com/smartcard-go/clikit/cobrax"
	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv-pki/internal/api"
	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/public"
	"github.com/smartcard-go/piv-pki/internal/workflow"
	"github.com/smartcard-go/piv-pki/web"
)

var version = "dev"

type serverConfig struct {
	configFile        string
	configUsed        string
	dbPath            string
	listenAddr        string
	publicAddr        string
	tlsCert           string
	tlsKey            string
	passphraseFile    string
	adminPassword     string
	mtlsHeader        string
	mtlsAllow         string
	corsOrigins       string
	reflect           bool
	maintainInterval  time.Duration
	logFormat         string
	temporalMode      string
	temporalAddress   string
	temporalNamespace string
	temporalDB        string
	temporalPort      int
	temporalTLSCert   string
	temporalTLSKey    string
	temporalTLSCA     string
}

var forbiddenSecretKeys = slices.Concat(
	clikitcfg.DefaultForbiddenSecretKeys,
	[]string{"passphrase", "admin-password", "admin_password"},
)

func main() {
	defer memguard.Purge()
	os.Exit(cobrax.Main(newRootCmd(), os.Args[1:]))
}

func newRootCmd() *cobra.Command {
	cfg := &serverConfig{}
	root := &cobra.Command{
		Use:           "piv-pki-server",
		Short:         "PIV Certification Authority server (ConnectRPC v2 + embedded web UI)",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			switch cmd.Name() {
			case cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd, "completion", "help":
				return nil
			}
			if p := cmd.Parent(); p != nil && p.Name() == "completion" {
				return nil
			}
			return cfg.load(cmd)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runServer(cmd.Context(), cfg)
		},
	}
	root.SetVersionTemplate("piv-pki-server {{.Version}}\n")

	pf := root.PersistentFlags()
	pf.StringVar(&cfg.configFile, "config", "", "YAML, TOML, or JSON config file (env PIV_PKI_SERVER_CONFIG)")
	pf.StringVar(&cfg.dbPath, "db", "./piv-pki.db", "SQLite database path")
	pf.StringVar(&cfg.listenAddr, "listen", "127.0.0.1:8443", "Admin API and web UI listen address")
	pf.StringVar(&cfg.publicAddr, "public-listen", ":8080", "Plain-HTTP CRL/AIA/OCSP listen address (empty to disable)")
	pf.StringVar(&cfg.tlsCert, "tls-cert", "", "TLS certificate PEM file for --listen")
	pf.StringVar(&cfg.tlsKey, "tls-key", "", "TLS private key PEM file for --listen")
	pf.StringVar(&cfg.passphraseFile, "passphrase-file", "", "File containing CA key passphrase for unattended unlock")
	pf.StringVar(&cfg.adminPassword, "admin-password", "", "Initial admin password (applied only when unconfigured)")
	pf.StringVar(&cfg.mtlsHeader, "mtls-header", "", "Reverse-proxy header holding client cert SHA-256 hex")
	pf.StringVar(&cfg.mtlsAllow, "mtls-allow", "", "Comma-separated allowed admin client cert SHA-256 fingerprints")
	pf.StringVar(&cfg.corsOrigins, "cors-origins", "", "Comma-separated allowed CORS origins (empty = same-origin only)")
	pf.BoolVar(&cfg.reflect, "reflect", false, "Enable gRPC server reflection (v1/v1alpha)")
	pf.DurationVar(&cfg.maintainInterval, "maintain-interval", time.Hour, "Background CRL/OCSP maintenance interval")
	pf.StringVar(&cfg.logFormat, "log-format", "text", "Log format: text or json")
	pf.StringVar(&cfg.temporalMode, "temporal-mode", "embedded", "Temporal workflow engine mode: embedded, external, or off")
	pf.StringVar(&cfg.temporalAddress, "temporal-address", "", "External Temporal frontend address (e.g. 127.0.0.1:7233)")
	pf.StringVar(&cfg.temporalNamespace, "temporal-namespace", "default", "Temporal namespace")
	pf.StringVar(&cfg.temporalDB, "temporal-db", "", "SQLite DB path for embedded Temporal (default: <db>-temporal.db)")
	pf.IntVar(&cfg.temporalPort, "temporal-port", 0, "Frontend gRPC port for embedded Temporal (0 = random loopback port)")
	pf.StringVar(&cfg.temporalTLSCert, "temporal-tls-cert", "", "Client TLS cert PEM for external Temporal")
	pf.StringVar(&cfg.temporalTLSKey, "temporal-tls-key", "", "Client TLS key PEM for external Temporal")
	pf.StringVar(&cfg.temporalTLSCA, "temporal-tls-ca", "", "Root CA PEM for external Temporal")

	cfgCmd := &cobra.Command{Use: "config", Short: "inspect resolved server configuration"}
	cfgCmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "show resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s := sheet.New(cmd.OutOrStdout())
			s.Row("Config file", cmpOr(cfg.configUsed, "(none)"))
			s.Row("DB", cfg.dbPath)
			s.Row("Listen", cfg.listenAddr)
			s.Row("Public listen", cmpOr(cfg.publicAddr, "(disabled)"))
			s.Row("TLS enabled", strconv.FormatBool(cfg.tlsCert != "" && cfg.tlsKey != ""))
			s.Row("CORS origins", cmpOr(cfg.corsOrigins, "(same-origin only)"))
			s.Row("Reflection", strconv.FormatBool(cfg.reflect))
			s.Row("Temporal mode", cfg.temporalMode)
			if cfg.temporalMode == "external" {
				s.Row("Temporal address", cfg.temporalAddress)
			} else if cfg.temporalMode == "embedded" {
				s.Row("Temporal DB", cfg.resolvedTemporalDB())
				s.Row("Temporal port", strconv.Itoa(cfg.temporalPort))
			}
			s.Row("Temporal namespace", cfg.temporalNamespace)
			s.Row("Maintain interval", cfg.maintainInterval.String())
			s.Row("Log format", cfg.logFormat)
			return s.Flush()
		},
	})
	root.AddCommand(cfgCmd)
	return root
}

func (c *serverConfig) load(cmd *cobra.Command) error {
	file := c.configFile
	if file == "" && !cmd.Flags().Changed("config") {
		file = os.Getenv("PIV_PKI_SERVER_CONFIG")
	}
	v, used, err := clikitcfg.Load(cmd, clikitcfg.Options{
		AppName:    "piv-pki-server",
		EnvPrefix:  "PIV_PKI",
		ConfigFile: file,
		Defaults: map[string]any{
			"db":                 "./piv-pki.db",
			"listen":             "127.0.0.1:8443",
			"public-listen":      ":8080",
			"maintain-interval":  time.Hour,
			"log-format":         "text",
			"temporal-mode":      "embedded",
			"temporal-namespace": "default",
		},
		ForbiddenKeys: forbiddenSecretKeys,
	})
	if err != nil {
		return err
	}
	c.configUsed = used
	c.dbPath = v.GetString("db")
	c.listenAddr = v.GetString("listen")
	c.publicAddr = v.GetString("public-listen")
	c.tlsCert = v.GetString("tls-cert")
	c.tlsKey = v.GetString("tls-key")
	c.passphraseFile = v.GetString("passphrase-file")
	if c.adminPassword == "" {
		c.adminPassword = os.Getenv("PIV_PKI_ADMIN_PASSWORD")
	}
	c.mtlsHeader = v.GetString("mtls-header")
	c.mtlsAllow = v.GetString("mtls-allow")
	c.corsOrigins = v.GetString("cors-origins")
	c.reflect = v.GetBool("reflect")
	c.maintainInterval = v.GetDuration("maintain-interval")
	c.logFormat = v.GetString("log-format")
	c.temporalMode = v.GetString("temporal-mode")
	c.temporalAddress = v.GetString("temporal-address")
	c.temporalNamespace = v.GetString("temporal-namespace")
	c.temporalDB = v.GetString("temporal-db")
	c.temporalPort = v.GetInt("temporal-port")
	c.temporalTLSCert = v.GetString("temporal-tls-cert")
	c.temporalTLSKey = v.GetString("temporal-tls-key")
	c.temporalTLSCA = v.GetString("temporal-tls-ca")
	return nil
}

func (c *serverConfig) resolvedTemporalDB() string {
	if c.temporalDB != "" {
		return c.temporalDB
	}
	if c.dbPath == ":memory:" {
		return ":memory:"
	}
	return strings.TrimSuffix(c.dbPath, ".db") + "-temporal.db"
}

func runServer(parent context.Context, cfg *serverConfig) error {
	var handler slog.Handler = slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})
	if strings.EqualFold(cfg.logFormat, "json") {
		handler = slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})
	}
	log := slog.New(handler)

	ctx, stop := signal.NotifyContext(parent, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	sqldb, err := db.Open(ctx, cfg.dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = sqldb.Close() }()

	engine, err := ca.New(ctx, sqldb)
	if err != nil {
		return err
	}
	defer engine.Close()

	authMgr := auth.New(engine.Queries(), auth.Options{
		MTLSHeader:     cfg.mtlsHeader,
		MTLSAllowedHex: splitCSV(cfg.mtlsAllow),
	})

	if cfg.adminPassword != "" {
		if configured, err := authMgr.IsConfigured(ctx); err == nil && !configured {
			if err := authMgr.SetPassword(ctx, cfg.adminPassword); err != nil {
				return fmt.Errorf("set initial admin password: %w", err)
			}
			log.Info("configured initial admin password")
		}
	}

	passphrase := os.Getenv("PIV_PKI_PASSPHRASE")
	if passphrase == "" && cfg.passphraseFile != "" {
		if info, statErr := os.Stat(cfg.passphraseFile); statErr == nil && info.Mode().Perm()&0o077 != 0 {
			log.Warn("passphrase file is accessible by group or others; restrict with chmod 600", "path", cfg.passphraseFile, "mode", fmt.Sprintf("%04o", info.Mode().Perm()))
		}
		b, err := os.ReadFile(cfg.passphraseFile)
		if err != nil {
			return fmt.Errorf("read passphrase file: %w", err)
		}
		passphrase = strings.TrimRight(string(b), "\r\n")
		clear(b)
	}
	if passphrase != "" && engine.IsInitialized() {
		if err := engine.Unlock(ctx, passphrase); err != nil {
			return fmt.Errorf("unlock PKI: %w", err)
		}
		log.Info("unlocked PKI keys into memguard enclave")
	}

	if !isLoopbackAddr(cfg.listenAddr) {
		if cfg.tlsCert == "" || cfg.tlsKey == "" {
			log.Warn("admin server listening on non-loopback address without TLS; terminate TLS in front or pass --tls-cert/--tls-key", "addr", cfg.listenAddr)
		}
		if cfg.mtlsHeader != "" {
			log.Warn("--mtls-header is enabled on a non-loopback address; ensure a firewall blocks direct access so clients cannot spoof the header", "addr", cfg.listenAddr)
		}
	}

	var runner workflow.Runner
	if strings.EqualFold(cfg.temporalMode, "off") {
		runner = workflow.StartLocal(ctx, engine, cfg.maintainInterval, log)
	} else {
		runner, err = workflow.Start(ctx, workflow.Config{
			Mode:             cfg.temporalMode,
			Address:          cfg.temporalAddress,
			Namespace:        cfg.temporalNamespace,
			DBPath:           cfg.resolvedTemporalDB(),
			FrontendPort:     cfg.temporalPort,
			TLSCert:          cfg.temporalTLSCert,
			TLSKey:           cfg.temporalTLSKey,
			TLSCA:            cfg.temporalTLSCA,
			MaintainInterval: cfg.maintainInterval,
		}, engine, log)
		if err != nil {
			return err
		}
	}
	defer runner.Stop()

	// Main admin mux: ConnectRPC v2 + embedded SvelteKit SPA.
	mux := http.NewServeMux()
	mux.Handle("/", web.Handler())
	apiSrv := api.New(engine, authMgr, api.Options{
		Reflect:     cfg.reflect,
		CORSOrigins: splitCSV(cfg.corsOrigins),
		RateLimit:   true,
	})
	adminHandler := apiSrv.Mount(mux)

	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)

	adminSrv := &http.Server{
		Addr:              cfg.listenAddr,
		Handler:           adminHandler,
		Protocols:         protos,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if cfg.tlsCert != "" && cfg.tlsKey != "" {
		adminSrv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS13,
			ClientAuth: tls.RequestClientCert,
		}
		protos.SetHTTP2(true)
	}

	errCh := make(chan error, 2)
	go func() {
		log.Info("admin server listening", "addr", cfg.listenAddr, "tls", cfg.tlsCert != "", "h2c", cfg.tlsCert == "", "reflect", cfg.reflect)
		var err error
		if cfg.tlsCert != "" && cfg.tlsKey != "" {
			err = adminSrv.ListenAndServeTLS(cfg.tlsCert, cfg.tlsKey)
		} else {
			err = adminSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", err)
		}
	}()

	var pubSrv *http.Server
	if cfg.publicAddr != "" {
		pubSrv = &http.Server{
			Addr:              cfg.publicAddr,
			Handler:           public.NewHandler(engine),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Info("public PKI server listening", "addr", cfg.publicAddr)
			if err := pubSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("public server: %w", err)
			}
		}()
	}

	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err := <-errCh:
		stop()
		return err
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = adminSrv.Shutdown(shutCtx)
	if pubSrv != nil {
		_ = pubSrv.Shutdown(shutCtx)
	}
	return nil
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
