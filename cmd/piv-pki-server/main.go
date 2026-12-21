// Command piv-pki-server runs the personal/homelab PIV Certification Authority
// server: ConnectRPC v2 API, embedded SvelteKit web UI, plain-HTTP CRL/AIA/OCSP
// distribution endpoint, and background maintenance scheduler.
//
// It has no PC/SC dependency and is safe to run headless in a container or VM.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/awnumar/memguard"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/cache"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/est"
	"github.com/smartcard-go/piv-pki/internal/scep"
)

var version = "dev"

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
	cfg.registerFlags(root)
	root.AddCommand(cfg.configCmd(), cfg.tpmCmd())
	return root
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
	authMgr.SetCertVerifier(engine.VerifyMTLSClientCert)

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
	if cfg.adminTailscale != "" {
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
	var scepHandler http.Handler
	if cfg.scepEnabled {
		scepHandler = scep.NewHandler(engine, scep.Options{
			ChallengePassword: cfg.scepChallenge,
			ValidityDays:      cfg.scepValidityDays,
		})
	}
	var oidcHandler *auth.OIDCHandler
	if strings.TrimSpace(cfg.oidcIssuer) != "" {
		var oidcHTTPClient *http.Client
		if tsInst != nil && isTailnetURL(cfg.oidcIssuer) {
			oidcHTTPClient = tsInst.httpClient
			log.InfoContext(ctx, "routing OIDC discovery and token requests over Tailscale tsnet", "issuer", cfg.oidcIssuer)
		}
		oidcHandler, err = initOIDCHandler(ctx, cfg, engine, authMgr, oidcHTTPClient, log)
		if err != nil {
			return err
		}
		authMgr.SetBearerVerifier(oidcHandler.VerifyBearerToken)
	}
	webauthnHandler := initWebAuthnHandler(engine, authMgr, runner.Notify)
	cliLoginHandler := initCLILoginHandler(engine, authMgr)

	trustedProxies, err := auth.ParseTrustedProxies(splitCSV(cfg.trustedProxies))
	if err != nil {
		return err
	}

	adminSrv := buildAdminServer(cfg, engine, authMgr, trustedProxies, runner.Notify, acmeHandler, estHandler, scepHandler, oidcHandler, webauthnHandler, cliLoginHandler)
	errCh := make(chan error, 3)
	var tsHTTP *http.Server
	localAdmin := cfg.adminTailscale == ""
	if localAdmin {
		go serveAdmin(ctx, adminSrv, cfg, log, errCh)
	} else {
		tsHTTP = serveTSNetHTTP(ctx, tsInst, adminSrv.Handler, cfg, log, errCh)
	}
	var cacheStore cache.Cache
	if strings.TrimSpace(cfg.cacheRedisURL) != "" {
		rc, cErr := cache.NewRedis(ctx, cfg.cacheRedisURL, "piv-pki:ocsp:", 60*time.Second)
		if cErr != nil {
			return cErr
		}
		cacheStore = rc
		log.InfoContext(ctx, "OCSP cache backend initialized", "backend", "redis")
	} else {
		cacheStore = cache.NewMemory(4096, 60*time.Second)
	}
	defer func() { _ = cacheStore.Close() }()

	pubSrv := servePublicHTTP(ctx, cfg, engine, sqldb, cacheStore, trustedProxies, scepHandler, log, errCh)

	select {
	case <-ctx.Done():
		log.InfoContext(ctx, "shutting down")
	case err := <-errCh:
		stop()
		return err
	}

	shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	shutdownServers(shutCtx, localAdmin, adminSrv, tsHTTP, pubSrv)
	if cfg.dbPath != ":memory:" {
		_, _ = sqldb.ExecContext(shutCtx, "PRAGMA wal_checkpoint(TRUNCATE);")
	}
	return nil
}
