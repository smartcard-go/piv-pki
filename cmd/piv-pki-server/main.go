// Command piv-pki-server runs the personal/homelab PIV Certification Authority
// server: ConnectRPC v2 API, embedded SvelteKit web UI, plain-HTTP CRL/AIA/OCSP
// distribution endpoint, and background maintenance scheduler.
//
// It has no PC/SC dependency and is safe to run headless in a container or VM.
package main

import (
	"context"
	"crypto/tls"
	"database/sql"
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
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/smartcard-go/piv-pki/internal/acme"
	"github.com/smartcard-go/piv-pki/internal/api"
	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
	"github.com/smartcard-go/piv-pki/internal/est"
	"github.com/smartcard-go/piv-pki/internal/public"
	"github.com/smartcard-go/piv-pki/internal/telemetry"
	"github.com/smartcard-go/piv-pki/internal/tlsconfig"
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
	metricsAddr       string
	otelEndpoint      string
	otelInsecure      bool
	tlsCert           string
	tlsKey            string
	passphraseFile    string
	adminPassword     string
	mtlsHeader        string
	mtlsAllow         string
	oidcIssuer        string
	oidcClientID      string
	oidcClientSecret  string
	oidcRedirectURL   string
	oidcAllowEmails   string
	oidcAllowGroups   string
	oidcAdminGroups   string
	oidcGroupsClaim   string
	oidcSelfService   bool
	oidcDisplayName   string
	corsOrigins       string
	reflect           bool
	acmeEnabled       bool
	acmeBaseURL       string
	acmeRequireEAB    bool
	acmeDomains       string
	acmeValidityDays  int
	estEnabled        bool
	estValidityDays   int
	backupDir         string
	backupInterval    time.Duration
	backupKeep        int
	alertWebhook      string
	alertWindow       time.Duration
	tsnetHostname     string
	tsnetStateDir     string
	tsnetAuthKey      string
	tsnetEphemeral    bool
	tsnetTLS          bool
	tsnetFunnel       bool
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
	[]string{
		"passphrase",
		"admin-password", "admin_password",
		"tsnet-authkey", "tsnet_authkey",
		"oidc-client-secret", "oidc_client_secret",
	},
)

func main() {
	code := cobrax.Main(newRootCmd(), os.Args[1:])
	memguard.Purge()
	os.Exit(code)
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
	pf.StringVar(&cfg.metricsAddr, "metrics-listen", "", "Prometheus /metrics HTTP listen address (e.g. 127.0.0.1:9090; empty to disable)")
	pf.StringVar(&cfg.otelEndpoint, "otel-endpoint", "", "OpenTelemetry OTLP gRPC endpoint (e.g. 127.0.0.1:4317; or set OTEL_EXPORTER_OTLP_ENDPOINT)")
	pf.BoolVar(&cfg.otelInsecure, "otel-insecure", false, "Use plaintext gRPC for OpenTelemetry OTLP exporter")
	pf.StringVar(&cfg.tlsCert, "tls-cert", "", "TLS certificate PEM file for --listen")
	pf.StringVar(&cfg.tlsKey, "tls-key", "", "TLS private key PEM file for --listen")
	pf.StringVar(&cfg.passphraseFile, "passphrase-file", "", "File containing CA key passphrase for unattended unlock")
	pf.StringVar(&cfg.adminPassword, "admin-password", "", "Initial admin password (applied only when unconfigured)")
	pf.StringVar(&cfg.mtlsHeader, "mtls-header", "", "Reverse-proxy header holding client cert SHA-256 hex")
	pf.StringVar(&cfg.mtlsAllow, "mtls-allow", "", "Comma-separated allowed admin client cert SHA-256 fingerprints")
	pf.StringVar(&cfg.oidcIssuer, "oidc-issuer", "", "OpenID Connect issuer URL (empty = disabled; e.g. https://auth.example.com)")
	pf.StringVar(&cfg.oidcClientID, "oidc-client-id", "", "OpenID Connect client ID")
	pf.StringVar(&cfg.oidcClientSecret, "oidc-client-secret", "", "OpenID Connect client secret (or set PIV_PKI_OIDC_CLIENT_SECRET env var)")
	pf.StringVar(&cfg.oidcRedirectURL, "oidc-redirect-url", "", "OpenID Connect callback URL (defaults to <scheme>://<host>/auth/oidc/callback)")
	pf.StringVar(&cfg.oidcAllowEmails, "oidc-allow-emails", "", "Comma-separated allowed OIDC admin emails or subject IDs")
	pf.StringVar(&cfg.oidcAllowGroups, "oidc-allow-groups", "", "Comma-separated allowed OIDC groups")
	pf.StringVar(&cfg.oidcAdminGroups, "oidc-admin-groups", "", "Comma-separated OIDC groups granted administrator role (others get cardholder role if --oidc-self-service)")
	pf.StringVar(&cfg.oidcGroupsClaim, "oidc-groups-claim", "groups", "OIDC ID token claim name containing user groups")
	pf.BoolVar(&cfg.oidcSelfService, "oidc-self-service", false, "Allow non-admin OIDC users to sign in with the cardholder self-service role")
	pf.StringVar(&cfg.oidcDisplayName, "oidc-display-name", "Single Sign-On (OIDC)", "Label shown on the OIDC sign-in button")
	pf.StringVar(&cfg.corsOrigins, "cors-origins", "", "Comma-separated allowed CORS origins (empty = same-origin only)")
	pf.BoolVar(&cfg.reflect, "reflect", false, "Enable gRPC server reflection (v1/v1alpha)")
	pf.BoolVar(&cfg.acmeEnabled, "acme", false, "Enable embedded RFC 8555 ACME server at /acme/directory")
	pf.StringVar(&cfg.acmeBaseURL, "acme-base-url", "", "Public ACME base URL (e.g. https://ca.home.arpa:8443/acme; defaults to listen address)")
	pf.BoolVar(&cfg.acmeRequireEAB, "acme-require-eab", true, "Require External Account Binding (EAB) for new ACME accounts")
	pf.StringVar(&cfg.acmeDomains, "acme-domains", "", "Comma-separated allowed ACME domain suffixes (e.g. home.arpa,internal; empty = any)")
	pf.IntVar(&cfg.acmeValidityDays, "acme-validity-days", 90, "Validity period in days for ACME-issued TLS certificates")
	pf.BoolVar(&cfg.estEnabled, "est", false, "Enable RFC 7030 EST server at /.well-known/est/")
	pf.IntVar(&cfg.estValidityDays, "est-validity-days", 90, "Validity period in days for EST-issued certificates")
	pf.StringVar(&cfg.backupDir, "backup-dir", "", "Directory for automated online SQLite backups (empty = disabled)")
	pf.DurationVar(&cfg.backupInterval, "backup-interval", 24*time.Hour, "Automated SQLite backup interval")
	pf.IntVar(&cfg.backupKeep, "backup-keep", 7, "Number of automated SQLite backups to retain")
	pf.StringVar(&cfg.alertWebhook, "alert-webhook", "", "Webhook URL for certificate/card expiry alerts (e.g. ntfy/Discord/Slack)")
	pf.DurationVar(&cfg.alertWindow, "alert-window", 14*24*time.Hour, "Alert when active certs or cards expire within this duration")
	pf.StringVar(&cfg.tsnetHostname, "tsnet-hostname", "", "Tailscale tsnet node hostname (empty = disabled; serves Admin API over Tailscale)")
	pf.StringVar(&cfg.tsnetStateDir, "tsnet-state-dir", "", "Directory for persistent Tailscale tsnet state (default: <db-dir>/tsnet)")
	pf.StringVar(&cfg.tsnetAuthKey, "tsnet-authkey", "", "Tailscale auth key (or set TS_AUTHKEY env var)")
	pf.BoolVar(&cfg.tsnetEphemeral, "tsnet-ephemeral", false, "Register the Tailscale tsnet node as ephemeral")
	pf.BoolVar(&cfg.tsnetTLS, "tsnet-tls", true, "Serve Admin API over automatic Tailscale HTTPS (:443); false uses HTTP (:80)")
	pf.BoolVar(&cfg.tsnetFunnel, "tsnet-funnel", false, "Expose Tailscale tsnet listener publicly via Tailscale Funnel (not recommended for Admin API)")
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
			s.Row("Listen", cmpOr(cfg.listenAddr, "(disabled)"))
			s.Row("Public listen", cmpOr(cfg.publicAddr, "(disabled)"))
			s.Row("Metrics listen", cmpOr(cfg.metricsAddr, "(disabled)"))
			s.Row("OTel OTLP endpoint", cmpOr(cfg.otelEndpoint, "(disabled)"))
			s.Row("TLS enabled", strconv.FormatBool(cfg.tlsCert != "" && cfg.tlsKey != ""))
			s.Row("OIDC issuer", cmpOr(cfg.oidcIssuer, "(disabled)"))
			if cfg.oidcIssuer != "" {
				s.Row("OIDC client ID", cfg.oidcClientID)
				s.Row("OIDC redirect URL", cmpOr(cfg.oidcRedirectURL, "(auto)"))
				s.Row("OIDC allow emails", cmpOr(cfg.oidcAllowEmails, "(any)"))
				s.Row("OIDC allow groups", cmpOr(cfg.oidcAllowGroups, "(any)"))
				s.Row("OIDC admin groups", cmpOr(cfg.oidcAdminGroups, "(none)"))
				s.Row("OIDC self-service", strconv.FormatBool(cfg.oidcSelfService))
				s.Row("OIDC display name", cfg.oidcDisplayName)
			}
			s.Row("Tailscale tsnet", cmpOr(cfg.tsnetHostname, "(disabled)"))
			if cfg.tsnetHostname != "" {
				s.Row("Tailscale state dir", cfg.resolvedTSNetDir())
				s.Row("Tailscale HTTPS", strconv.FormatBool(cfg.tsnetTLS || cfg.tsnetFunnel))
			}
			s.Row("CORS origins", cmpOr(cfg.corsOrigins, "(same-origin only)"))
			s.Row("Reflection", strconv.FormatBool(cfg.reflect))
			s.Row("ACME enabled", strconv.FormatBool(cfg.acmeEnabled))
			if cfg.acmeEnabled {
				s.Row("ACME base URL", cfg.resolvedACMEBaseURL(""))
				s.Row("ACME require EAB", strconv.FormatBool(cfg.acmeRequireEAB))
				s.Row("ACME domains", cmpOr(cfg.acmeDomains, "(any)"))
				s.Row("ACME validity days", strconv.Itoa(cfg.acmeValidityDays))
			}
			s.Row("EST enabled", strconv.FormatBool(cfg.estEnabled))
			s.Row("Backup dir", cmpOr(cfg.backupDir, "(disabled)"))
			s.Row("Alert webhook", cmpOr(cfg.alertWebhook, "(disabled)"))
			s.Row("Temporal mode", cfg.temporalMode)
			switch cfg.temporalMode {
			case "external":
				s.Row("Temporal address", cfg.temporalAddress)
			case "embedded":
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
			"oidc-groups-claim":  "groups",
			"oidc-display-name":  "Single Sign-On (OIDC)",
			"acme-require-eab":   true,
			"acme-validity-days": 90,
			"est-validity-days":  90,
			"backup-interval":    24 * time.Hour,
			"backup-keep":        7,
			"alert-window":       14 * 24 * time.Hour,
			"tsnet-tls":          true,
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
	c.metricsAddr = v.GetString("metrics-listen")
	c.otelEndpoint = v.GetString("otel-endpoint")
	c.otelInsecure = v.GetBool("otel-insecure")
	c.tlsCert = v.GetString("tls-cert")
	c.tlsKey = v.GetString("tls-key")
	c.passphraseFile = v.GetString("passphrase-file")
	if c.adminPassword == "" {
		c.adminPassword = os.Getenv("PIV_PKI_ADMIN_PASSWORD")
	}
	c.mtlsHeader = v.GetString("mtls-header")
	c.mtlsAllow = v.GetString("mtls-allow")
	c.oidcIssuer = v.GetString("oidc-issuer")
	c.oidcClientID = v.GetString("oidc-client-id")
	if c.oidcClientSecret == "" {
		c.oidcClientSecret = os.Getenv("PIV_PKI_OIDC_CLIENT_SECRET")
	}
	c.oidcRedirectURL = v.GetString("oidc-redirect-url")
	c.oidcAllowEmails = v.GetString("oidc-allow-emails")
	c.oidcAllowGroups = v.GetString("oidc-allow-groups")
	c.oidcAdminGroups = v.GetString("oidc-admin-groups")
	c.oidcGroupsClaim = v.GetString("oidc-groups-claim")
	c.oidcSelfService = v.GetBool("oidc-self-service")
	c.oidcDisplayName = v.GetString("oidc-display-name")
	c.corsOrigins = v.GetString("cors-origins")
	c.reflect = v.GetBool("reflect")
	c.acmeEnabled = v.GetBool("acme")
	c.acmeBaseURL = v.GetString("acme-base-url")
	c.acmeRequireEAB = v.GetBool("acme-require-eab")
	c.acmeDomains = v.GetString("acme-domains")
	c.acmeValidityDays = v.GetInt("acme-validity-days")
	c.estEnabled = v.GetBool("est")
	c.estValidityDays = v.GetInt("est-validity-days")
	c.backupDir = v.GetString("backup-dir")
	c.backupInterval = v.GetDuration("backup-interval")
	c.backupKeep = v.GetInt("backup-keep")
	c.alertWebhook = v.GetString("alert-webhook")
	c.alertWindow = v.GetDuration("alert-window")
	c.tsnetHostname = v.GetString("tsnet-hostname")
	c.tsnetStateDir = v.GetString("tsnet-state-dir")
	c.tsnetEphemeral = v.GetBool("tsnet-ephemeral")
	c.tsnetTLS = v.GetBool("tsnet-tls")
	c.tsnetFunnel = v.GetBool("tsnet-funnel")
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

	telProv, err := initTelemetry(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = telProv.Shutdown(shutCtx)
	}()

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

	if reg, regErr := registerPKIStateMetrics(engine); regErr == nil {
		defer func() { _ = reg.Unregister() }()
	}

	authMgr := auth.New(engine.Queries(), auth.Options{
		MTLSHeader:     cfg.mtlsHeader,
		MTLSAllowedHex: splitCSV(cfg.mtlsAllow),
	})

	if err := bootstrapAuthAndUnlock(ctx, cfg, engine, authMgr, log); err != nil {
		return err
	}
	warnListenConfig(ctx, cfg, log)

	runner, err := startWorkflowRunner(ctx, cfg, engine, sqldb, log)
	if err != nil {
		return err
	}
	defer runner.Stop()

	var tsInst *tsnetInstance
	var tsFQDN string
	if strings.TrimSpace(cfg.tsnetHostname) != "" {
		tsInst, err = startTSNet(ctx, cfg, log)
		if err != nil {
			return err
		}
		tsFQDN = tsInst.fqdn
		defer func() { _ = tsInst.close() }()
	}

	var acmeHandler http.Handler
	if cfg.acmeEnabled {
		acmeHandler, err = initACMEHandler(ctx, cfg, engine, sqldb, tsFQDN, log)
		if err != nil {
			return err
		}
	}
	var estHandler http.Handler
	if cfg.estEnabled {
		estHandler = est.NewHandler(engine, authMgr, est.Options{ValidityDays: cfg.estValidityDays})
	}
	var oidcHandler *auth.OIDCHandler
	if strings.TrimSpace(cfg.oidcIssuer) != "" {
		oidcHandler, err = initOIDCHandler(ctx, cfg, engine, authMgr, log)
		if err != nil {
			return err
		}
	}
	webauthnHandler := initWebAuthnHandler(engine, authMgr)
	cliLoginHandler := initCLILoginHandler(engine, authMgr)

	adminSrv := buildAdminServer(cfg, engine, authMgr, acmeHandler, estHandler, oidcHandler, webauthnHandler, cliLoginHandler)
	errCh := make(chan error, 4)
	if cfg.listenAddr != "" {
		go serveAdmin(ctx, adminSrv, cfg, log, errCh)
	}
	tsHTTP := serveTSNetHTTP(ctx, tsInst, adminSrv.Handler, cfg, log, errCh)
	pubSrv := servePublicHTTP(ctx, cfg, engine, log, errCh)
	metricsSrv := serveMetricsHTTP(ctx, cfg, telProv, log, errCh)

	select {
	case <-ctx.Done():
		log.InfoContext(ctx, "shutting down")
	case err := <-errCh:
		stop()
		return err
	}

	shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	shutdownServers(shutCtx, cfg.listenAddr != "", adminSrv, tsHTTP, pubSrv, metricsSrv)
	return nil
}

func shutdownServers(ctx context.Context, hasAdmin bool, adminSrv, tsHTTP, pubSrv, metricsSrv *http.Server) {
	if hasAdmin && adminSrv != nil {
		_ = adminSrv.Shutdown(ctx)
	}
	for _, s := range []*http.Server{tsHTTP, pubSrv, metricsSrv} {
		if s != nil {
			_ = s.Shutdown(ctx)
		}
	}
}

func initTelemetry(ctx context.Context, cfg *serverConfig, log *slog.Logger) (*telemetry.Provider, error) {
	p, err := telemetry.Init(ctx, telemetry.Config{
		ServiceName:    "piv-pki-server",
		ServiceVersion: version,
		OTLPEndpoint:   cfg.otelEndpoint,
		OTLPInsecure:   cfg.otelInsecure,
		Prometheus:     cfg.metricsAddr != "",
	})
	if err != nil {
		return nil, fmt.Errorf("init telemetry: %w", err)
	}
	if cfg.otelEndpoint != "" || os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" || cfg.metricsAddr != "" {
		log.InfoContext(ctx, "OpenTelemetry initialized", "otlp_endpoint", cmpOr(cfg.otelEndpoint, os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")), "prometheus", cfg.metricsAddr != "")
	}
	return p, nil
}

func registerPKIStateMetrics(engine *ca.Engine) (interface{ Unregister() error }, error) {
	return telemetry.RegisterPKIStateMetrics(func(ctx context.Context) (telemetry.PKIStateSnapshot, error) {
		d, err := engine.GetDashboard(ctx)
		if err != nil {
			return telemetry.PKIStateSnapshot{}, err
		}
		return telemetry.PKIStateSnapshot{
			Unlocked:     d.Unlocked,
			Authorities:  d.Counts.AuthoritiesCount,
			Cardholders:  d.Counts.CardholdersCount,
			Cards:        d.Counts.CardsCount,
			ActiveCards:  d.Counts.ActiveCardsCount,
			Certificates: d.Counts.CertificatesCount,
			RevokedCerts: d.Counts.RevokedCount,
			ExpiringSoon: d.Counts.ExpiringSoonCount,
			EscrowedKeys: d.Counts.EscrowedKeysCount,
		}, nil
	})
}

func initACMEHandler(ctx context.Context, cfg *serverConfig, engine *ca.Engine, sqldb *sql.DB, tsFQDN string, log *slog.Logger) (http.Handler, error) {
	baseURL := cfg.resolvedACMEBaseURL(tsFQDN)
	acmeSrv, err := acme.New(ctx, engine, sqldb, acme.Options{
		BaseURL:              baseURL,
		AllowInsecureBaseURL: strings.HasPrefix(baseURL, "http://"),
		RequireEAB:           cfg.acmeRequireEAB,
		AllowedDomains:       splitCSV(cfg.acmeDomains),
		ValidityDays:         cfg.acmeValidityDays,
		Logger:               log.With("component", "acme"),
	})
	if err != nil {
		return nil, fmt.Errorf("init ACME server: %w", err)
	}
	go func() {
		if err := acmeSrv.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			log.ErrorContext(ctx, "ACME worker exited", "err", err)
		}
	}()
	return acmeSrv, nil
}

func initOIDCHandler(ctx context.Context, cfg *serverConfig, engine *ca.Engine, authMgr auth.Authenticator, log *slog.Logger) (*auth.OIDCHandler, error) {
	h, err := auth.NewOIDCHandler(ctx, authMgr, &auth.OIDCConfig{
		IssuerURL:    cfg.oidcIssuer,
		ClientID:     cfg.oidcClientID,
		ClientSecret: cfg.oidcClientSecret,
		RedirectURL:  cfg.oidcRedirectURL,
		AllowEmails:  splitCSV(cfg.oidcAllowEmails),
		AllowGroups:  splitCSV(cfg.oidcAllowGroups),
		AdminGroups:  splitCSV(cfg.oidcAdminGroups),
		GroupsClaim:  cfg.oidcGroupsClaim,
		SelfService:  cfg.oidcSelfService,
		DisplayName:  cfg.oidcDisplayName,
		OnLogin: func(loginCtx context.Context, subject, role string) {
			telemetry.RecordAuthEvent(loginCtx, "oidc", "success")
			_ = engine.Queries().InsertAuditLog(loginCtx, sqlcgen.InsertAuditLogParams{
				Actor:      subject,
				Action:     "auth.login_oidc",
				TargetType: "session",
				TargetID:   subject,
				Detail:     fmt.Sprintf("role=%s issuer=%s", role, cfg.oidcIssuer),
				CreatedAt:  time.Now().UTC().Format(time.RFC3339),
			})
		},
	})
	if err != nil {
		return nil, fmt.Errorf("init OIDC: %w", err)
	}
	log.InfoContext(ctx, "OpenID Connect login enabled", "issuer", cfg.oidcIssuer, "display_name", h.DisplayName(), "self_service", cfg.oidcSelfService)
	return h, nil
}

func initWebAuthnHandler(engine *ca.Engine, authMgr auth.Authenticator) *auth.WebAuthnHandler {
	return auth.NewWebAuthnHandler(engine.Queries(), authMgr, auth.WebAuthnConfig{
		RPDisplayName: "piv-pki",
		OnAudit: func(ctx context.Context, actor, action, targetID, detail string) {
			if action == "auth.login_webauthn" {
				telemetry.RecordAuthEvent(ctx, "webauthn", "success")
			}
			_ = engine.Queries().InsertAuditLog(ctx, sqlcgen.InsertAuditLogParams{
				Actor:      actor,
				Action:     action,
				TargetType: "webauthn",
				TargetID:   targetID,
				Detail:     detail,
				CreatedAt:  time.Now().UTC().Format(time.RFC3339),
			})
		},
	})
}

func initCLILoginHandler(engine *ca.Engine, authMgr auth.Authenticator) *auth.CLILoginHandler {
	return auth.NewCLILoginHandler(authMgr, func(ctx context.Context, actor, tokenID, tokenName string) {
		telemetry.RecordAuthEvent(ctx, "cli_login", "success")
		_ = engine.Queries().InsertAuditLog(ctx, sqlcgen.InsertAuditLogParams{
			Actor:      actor,
			Action:     "auth.cli_login",
			TargetType: "api_token",
			TargetID:   tokenID,
			Detail:     tokenName,
			CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		})
	})
}

func serveTSNetHTTP(ctx context.Context, tsInst *tsnetInstance, h http.Handler, cfg *serverConfig, log *slog.Logger, errCh chan<- error) *http.Server {
	if tsInst == nil {
		return nil
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		scheme := "https"
		if !cfg.tsnetTLS && !cfg.tsnetFunnel {
			scheme = "http"
		}
		log.InfoContext(ctx, "Tailscale tsnet admin server listening", "url", scheme+"://"+cmpOr(tsInst.fqdn, cfg.tsnetHostname), "funnel", cfg.tsnetFunnel, "acme", cfg.acmeEnabled, "est", cfg.estEnabled)
		if err := srv.Serve(tsInst.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("tsnet server: %w", err)
		}
	}()
	return srv
}

func servePublicHTTP(ctx context.Context, cfg *serverConfig, engine *ca.Engine, log *slog.Logger, errCh chan<- error) *http.Server {
	if cfg.publicAddr == "" {
		return nil
	}
	srv := &http.Server{
		Addr:              cfg.publicAddr,
		Handler:           otelhttp.NewHandler(public.NewHandler(engine), "piv-pki-public"),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.InfoContext(ctx, "public PKI server listening", "addr", cfg.publicAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("public server: %w", err)
		}
	}()
	return srv
}

func serveMetricsHTTP(ctx context.Context, cfg *serverConfig, telProv *telemetry.Provider, log *slog.Logger, errCh chan<- error) *http.Server {
	if cfg.metricsAddr == "" || telProv == nil || telProv.MetricsHandler() == nil {
		return nil
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", telProv.MetricsHandler())
	srv := &http.Server{
		Addr:              cfg.metricsAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.InfoContext(ctx, "Prometheus metrics server listening", "addr", cfg.metricsAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("metrics server: %w", err)
		}
	}()
	return srv
}

func (c *serverConfig) resolvedACMEBaseURL(tsFQDN string) string {
	if strings.TrimSpace(c.acmeBaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(c.acmeBaseURL), "/")
	}
	if tsFQDN != "" {
		scheme := "https"
		if !c.tsnetTLS && !c.tsnetFunnel {
			scheme = "http"
		}
		return scheme + "://" + tsFQDN + "/acme"
	}
	scheme := "http"
	if c.tlsCert != "" && c.tlsKey != "" {
		scheme = "https"
	}
	return scheme + "://" + c.listenAddr + "/acme"
}

func bootstrapAuthAndUnlock(ctx context.Context, cfg *serverConfig, engine *ca.Engine, authMgr auth.Authenticator, log *slog.Logger) error {
	if cfg.adminPassword != "" {
		if err := authMgr.SetPasswordIfUnconfigured(ctx, cfg.adminPassword); err == nil {
			log.InfoContext(ctx, "configured initial admin password")
		} else if !errors.Is(err, auth.ErrAlreadyConfigured) {
			return fmt.Errorf("set initial admin password: %w", err)
		}
	}

	passphrase := os.Getenv("PIV_PKI_PASSPHRASE")
	if passphrase == "" && cfg.passphraseFile != "" {
		if info, statErr := os.Stat(cfg.passphraseFile); statErr == nil && info.Mode().Perm()&0o077 != 0 {
			log.WarnContext(ctx, "passphrase file is accessible by group or others; restrict with chmod 600", "path", cfg.passphraseFile, "mode", fmt.Sprintf("%04o", info.Mode().Perm()))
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
		log.InfoContext(ctx, "unlocked PKI keys into memguard enclave")
	}
	return nil
}

func warnListenConfig(ctx context.Context, cfg *serverConfig, log *slog.Logger) {
	if isLoopbackAddr(cfg.listenAddr) {
		return
	}
	if cfg.tlsCert == "" || cfg.tlsKey == "" {
		log.WarnContext(ctx, "admin server listening on non-loopback address without TLS; terminate TLS in front or pass --tls-cert/--tls-key", "addr", cfg.listenAddr)
	}
	if cfg.mtlsHeader != "" {
		log.WarnContext(ctx, "--mtls-header is enabled on a non-loopback address; ensure a firewall blocks direct access so clients cannot spoof the header", "addr", cfg.listenAddr)
	}
}

func startWorkflowRunner(ctx context.Context, cfg *serverConfig, engine *ca.Engine, sqldb *sql.DB, log *slog.Logger) (workflow.Runner, error) {
	if strings.EqualFold(cfg.temporalMode, "off") {
		return workflow.StartLocal(ctx, engine, cfg.maintainInterval, log), nil
	}
	return workflow.Start(ctx, &workflow.Config{
		Mode:             cfg.temporalMode,
		Address:          cfg.temporalAddress,
		Namespace:        cfg.temporalNamespace,
		DBPath:           cfg.resolvedTemporalDB(),
		FrontendPort:     cfg.temporalPort,
		TLSCert:          cfg.temporalTLSCert,
		TLSKey:           cfg.temporalTLSKey,
		TLSCA:            cfg.temporalTLSCA,
		MaintainInterval: cfg.maintainInterval,
		DB:               sqldb,
		BackupDir:        cfg.backupDir,
		BackupInterval:   cfg.backupInterval,
		BackupKeep:       cfg.backupKeep,
		AlertWebhook:     cfg.alertWebhook,
		AlertWindow:      cfg.alertWindow,
	}, engine, log)
}

func buildAdminServer(cfg *serverConfig, engine *ca.Engine, authMgr auth.Authenticator, acmeHandler, estHandler http.Handler, oidcHandler *auth.OIDCHandler, webauthnHandler *auth.WebAuthnHandler, cliLoginHandler *auth.CLILoginHandler) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/", web.Handler())
	apiOpts := api.Options{
		Reflect:                cfg.reflect,
		CORSOrigins:            splitCSV(cfg.corsOrigins),
		RateLimit:              true,
		HasWebAuthnCredentials: webauthnHandler.HasCredentials,
	}
	if oidcHandler != nil {
		apiOpts.OIDCEnabled = true
		apiOpts.OIDCDisplayName = oidcHandler.DisplayName()
	}
	apiSrv := api.New(engine, authMgr, apiOpts)
	handler := apiSrv.Mount(mux)

	outer := http.NewServeMux()
	if acmeHandler != nil {
		outer.Handle("/acme/", acmeHandler)
	}
	if estHandler != nil {
		outer.Handle("/.well-known/est/", estHandler)
	}
	if oidcHandler != nil {
		outer.Handle("/auth/oidc/", oidcHandler)
	}
	if webauthnHandler != nil {
		outer.Handle("/auth/webauthn/", webauthnHandler)
	}
	if cliLoginHandler != nil {
		outer.Handle("/auth/cli/", cliLoginHandler)
	}
	outer.Handle("/", handler)
	handler = otelhttp.NewHandler(outer, "piv-pki-admin")

	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)

	srv := &http.Server{
		Addr:              cfg.listenAddr,
		Handler:           handler,
		Protocols:         protos,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if cfg.tlsCert != "" && cfg.tlsKey != "" {
		srv.TLSConfig = tlsconfig.Server(tls.RequestClientCert)
		protos.SetHTTP2(true)
	}
	return srv
}

func serveAdmin(ctx context.Context, srv *http.Server, cfg *serverConfig, log *slog.Logger, errCh chan<- error) {
	hasTLS := cfg.tlsCert != "" && cfg.tlsKey != ""
	log.InfoContext(ctx, "admin server listening", "addr", cfg.listenAddr, "tls", hasTLS, "h2c", !hasTLS, "reflect", cfg.reflect, "acme", cfg.acmeEnabled, "est", cfg.estEnabled, "oidc", cfg.oidcIssuer != "")
	var err error
	if hasTLS {
		err = srv.ListenAndServeTLS(cfg.tlsCert, cfg.tlsKey)
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		errCh <- fmt.Errorf("admin server: %w", err)
	}
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(s, ",") {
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
