package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/smartcard-go/piv-pki/internal/acme"
	"github.com/smartcard-go/piv-pki/internal/api"
	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/cache"
	"github.com/smartcard-go/piv-pki/internal/keystore"
	"github.com/smartcard-go/piv-pki/internal/notify"
	"github.com/smartcard-go/piv-pki/internal/public"
	"github.com/smartcard-go/piv-pki/internal/telemetry"
	"github.com/smartcard-go/piv-pki/internal/tlsconfig"
	"github.com/smartcard-go/piv-pki/internal/workflow"
	"github.com/smartcard-go/piv-pki/web"
)

func shutdownServers(ctx context.Context, hasAdmin bool, adminSrv, tsHTTP, pubSrv *http.Server) {
	if hasAdmin && adminSrv != nil {
		_ = adminSrv.Shutdown(ctx)
	}
	for _, s := range []*http.Server{tsHTTP, pubSrv} {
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
	})
	if err != nil {
		return nil, fmt.Errorf("init telemetry: %w", err)
	}
	if ep := cmpOr(cfg.otelEndpoint, os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")); ep != "" {
		log.InfoContext(ctx, "OpenTelemetry OTLP exporter initialized", "otlp_endpoint", ep)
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

func initOIDCHandler(ctx context.Context, cfg *serverConfig, engine *ca.Engine, authMgr auth.Authenticator, oidcHTTPClient *http.Client, log *slog.Logger) (*auth.OIDCHandler, error) {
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
		HTTPClient:   oidcHTTPClient,
		OnLogin: func(loginCtx context.Context, subject, role string) {
			telemetry.RecordAuthEvent(loginCtx, "oidc", "success")
			engine.Audit(loginCtx, subject, "auth.login_oidc", "session", subject, fmt.Sprintf("role=%s issuer=%s", role, cfg.oidcIssuer))
		},
	})
	if err != nil {
		return nil, fmt.Errorf("init OIDC: %w", err)
	}
	log.InfoContext(ctx, "OpenID Connect login enabled", "issuer", cfg.oidcIssuer, "display_name", h.DisplayName(), "self_service", cfg.oidcSelfService)
	return h, nil
}

func initWebAuthnHandler(engine *ca.Engine, authMgr auth.Authenticator, notifyFn func(context.Context, *notify.Event) error) *auth.WebAuthnHandler {
	return auth.NewWebAuthnHandler(engine.Queries(), authMgr, auth.WebAuthnConfig{
		RPDisplayName: "piv-pki",
		OnAudit: func(ctx context.Context, actor, action, targetID, detail string) {
			if action == "auth.login_webauthn" {
				telemetry.RecordAuthEvent(ctx, "webauthn", "success")
			}
			engine.Audit(ctx, actor, action, "webauthn", targetID, detail)
			if action == "auth.register_webauthn" && notifyFn != nil {
				_ = notifyFn(ctx, &notify.Event{
					Source:   "piv-pki",
					Title:    "piv-pki: New admin passkey registered",
					Summary:  fmt.Sprintf("Passkey %q registered by %s", detail, actor),
					Severity: "warning",
					SentAt:   time.Now().UTC(),
					Count:    1,
				})
			}
		},
	})
}

func initCLILoginHandler(engine *ca.Engine, authMgr auth.Authenticator) *auth.CLILoginHandler {
	return auth.NewCLILoginHandler(authMgr, func(ctx context.Context, actor, tokenID, tokenName string) {
		telemetry.RecordAuthEvent(ctx, "cli_login", "success")
		engine.Audit(ctx, actor, "auth.cli_login", "api_token", tokenID, tokenName)
	})
}

func serveTSNetHTTP(ctx context.Context, tsInst *tsnetInstance, h http.Handler, cfg *serverConfig, log *slog.Logger, errCh chan<- error) *http.Server {
	if tsInst == nil {
		return nil
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	go func() {
		scheme := "https"
		if !cfg.adminTailscaleTLS && !cfg.adminTailscaleFunnel {
			scheme = "http"
		}
		log.InfoContext(ctx, "Tailscale tsnet admin server listening", "url", scheme+"://"+cmpOr(tsInst.fqdn, cfg.adminTailscale), "funnel", cfg.adminTailscaleFunnel, "acme", cfg.acmeEnabled, "est", cfg.estEnabled)
		if err := srv.Serve(tsInst.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("tsnet server: %w", err)
		}
	}()
	return srv
}

func servePublicHTTP(ctx context.Context, cfg *serverConfig, engine *ca.Engine, sqldb *sql.DB, cacheStore cache.Cache, trustedProxies *auth.TrustedProxies, scepHandler http.Handler, log *slog.Logger, errCh chan<- error) *http.Server {
	if cfg.publicAddr == "" {
		return nil
	}
	pubHandler := public.NewHandlerWithOptions(engine, public.Options{
		Minimal: cfg.publicMinimal,
		Cache:   cacheStore,
		ReadyCheck: func(rctx context.Context) error {
			if err := sqldb.PingContext(rctx); err != nil {
				return fmt.Errorf("database unreachable: %w", err)
			}
			if !engine.IsInitialized() {
				return errors.New("PKI not initialized")
			}
			if !engine.IsUnlocked() {
				return errors.New("PKI locked")
			}
			return nil
		},
	})
	engine.OnRevoke(pubHandler.InvalidateOCSPCache)

	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	if scepHandler != nil && cfg.publicSCEP {
		r.With(auth.HTTPRateLimit(20, 2*time.Minute, trustedProxies)).Handle("/scep", scepHandler)
	}
	r.Group(func(hr chi.Router) {
		hr.Use(auth.HTTPRateLimit(30, 3*time.Second, trustedProxies))
		hr.Handle("/ocsp", pubHandler)
		hr.Handle("/ocsp/*", pubHandler)
		hr.Handle("/qr/*", pubHandler)
	})
	r.With(auth.HTTPRateLimit(120, 2*time.Second, trustedProxies)).Handle("/*", pubHandler)

	wrapped := otelhttp.NewHandler(auth.WithTrustedProxies(trustedProxies, r), "piv-pki-public")
	srv := &http.Server{
		Addr:              cfg.publicAddr,
		Handler:           wrapped,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	go func() {
		log.InfoContext(ctx, "public PKI server listening", "addr", cfg.publicAddr, "minimal", cfg.publicMinimal, "public_scep", scepHandler != nil && cfg.publicSCEP)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("public server: %w", err)
		}
	}()
	return srv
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
	if passphrase == "" && cfg.tpmPassphraseBlob != "" {
		blob, err := os.ReadFile(cfg.tpmPassphraseBlob)
		if err != nil {
			return fmt.Errorf("read TPM passphrase blob: %w", err)
		}
		unsealed, err := keystore.UnsealFromTPM(cfg.tpmDevice, blob)
		if err != nil {
			return fmt.Errorf("unseal TPM passphrase: %w", err)
		}
		passphrase = strings.TrimRight(string(unsealed), "\r\n")
		clear(unsealed)
	}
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
	if cfg.adminTailscale != "" || isLoopbackAddr(cfg.adminListen) {
		return
	}
	if cfg.tlsCert == "" || cfg.tlsKey == "" {
		log.WarnContext(ctx, "admin server listening on non-loopback address without TLS; terminate TLS in front or pass --tls-cert/--tls-key", "addr", cfg.adminListen)
	}
	if cfg.mtlsHeader != "" {
		log.WarnContext(ctx, "--mtls-header is enabled on a non-loopback address; ensure a firewall blocks direct access so clients cannot spoof the header", "addr", cfg.adminListen)
	}
}

func buildNotifier(cfg *serverConfig) (notify.Notifier, notify.DirectSender, error) {
	var list []notify.Notifier
	var emailNotifier notify.DirectSender
	if strings.TrimSpace(cfg.alertWebhook) != "" {
		var opts []notify.WebhookOption
		if cfg.alertWebhookSecret != "" {
			opts = append(opts, notify.WithWebhookSecret(cfg.alertWebhookSecret))
		}
		wh, err := notify.NewWebhook(cfg.alertWebhook, opts...)
		if err != nil {
			return nil, nil, fmt.Errorf("init alert webhook: %w", err)
		}
		list = append(list, wh)
	}
	if strings.TrimSpace(cfg.alertSlackWebhook) != "" {
		sw, err := notify.NewSlackWebhook(cfg.alertSlackWebhook, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("init Slack webhook: %w", err)
		}
		list = append(list, sw)
	}
	if strings.TrimSpace(cfg.alertSlackToken) != "" || strings.TrimSpace(cfg.alertSlackChannel) != "" {
		sb, err := notify.NewSlackBot(cfg.alertSlackToken, cfg.alertSlackChannel)
		if err != nil {
			return nil, nil, fmt.Errorf("init Slack bot: %w", err)
		}
		list = append(list, sb)
	}
	if strings.TrimSpace(cfg.alertSMTPHost) != "" {
		em, err := notify.NewEmail(notify.EmailConfig{
			Host:     cfg.alertSMTPHost,
			Port:     cfg.alertSMTPPort,
			Username: cfg.alertSMTPUser,
			Password: cfg.alertSMTPPass,
			From:     cfg.alertSMTPFrom,
			To:       splitCSV(cfg.alertSMTPTo),
		})
		if err != nil {
			return nil, nil, fmt.Errorf("init SMTP email notifier: %w", err)
		}
		emailNotifier = em
		list = append(list, em)
	}
	return notify.Multi(list...), emailNotifier, nil
}

func startWorkflowRunner(ctx context.Context, cfg *serverConfig, engine *ca.Engine, sqldb *sql.DB, log *slog.Logger) (workflow.Runner, error) {
	notifier, emailNotifier, err := buildNotifier(cfg)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(cfg.temporalMode, "off") {
		return workflow.StartLocal(ctx, engine, cfg.maintainInterval, notifier, log), nil
	}
	return workflow.Start(ctx, &workflow.Config{
		Mode:                cfg.temporalMode,
		Address:             cfg.temporalAddress,
		Namespace:           cfg.temporalNamespace,
		DBPath:              cfg.resolvedTemporalDB(),
		FrontendPort:        cfg.temporalPort,
		TLSCert:             cfg.temporalTLSCert,
		TLSKey:              cfg.temporalTLSKey,
		TLSCA:               cfg.temporalTLSCA,
		MaintainInterval:    cfg.maintainInterval,
		DB:                  sqldb,
		BackupDir:           cfg.backupDir,
		BackupInterval:      cfg.backupInterval,
		BackupKeep:          cfg.backupKeep,
		BackupAgeRecipients: splitCSV(cfg.backupAgeRecipients),
		Notifier:            notifier,
		EmailNotifier:       emailNotifier,
		AlertWindow:         cfg.alertWindow,
	}, engine, log)
}

func buildAdminServer(cfg *serverConfig, engine *ca.Engine, authMgr auth.Authenticator, trustedProxies *auth.TrustedProxies, notifyFn func(context.Context, *notify.Event) error, acmeHandler, estHandler, scepHandler http.Handler, oidcHandler *auth.OIDCHandler, webauthnHandler *auth.WebAuthnHandler, cliLoginHandler *auth.CLILoginHandler) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/", web.Handler())
	apiOpts := api.Options{
		Reflect:                cfg.reflect,
		CORSOrigins:            splitCSV(cfg.corsOrigins),
		RateLimit:              true,
		TrustedProxies:         trustedProxies,
		ScriptCSPHashes:        web.ScriptCSPHashes(),
		HasWebAuthnCredentials: webauthnHandler.HasCredentials,
		Notify:                 notifyFn,
	}
	if oidcHandler != nil {
		apiOpts.OIDCEnabled = true
		apiOpts.OIDCDisplayName = oidcHandler.DisplayName()
	}
	apiSrv := api.New(engine, authMgr, apiOpts)
	handler := apiSrv.Mount(mux)

	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	if acmeHandler != nil {
		r.Handle("/acme/*", acmeHandler)
	}
	if estHandler != nil {
		r.Handle("/.well-known/est/*", estHandler)
	}
	if scepHandler != nil {
		r.Handle("/scep", scepHandler)
	}
	r.Group(func(ar chi.Router) {
		ar.Use(auth.HTTPRateLimit(20, 2*time.Minute, trustedProxies))
		if oidcHandler != nil {
			ar.Handle("/auth/oidc/*", oidcHandler)
		}
		if webauthnHandler != nil {
			ar.Handle("/auth/webauthn/*", webauthnHandler)
		}
		if cliLoginHandler != nil {
			ar.Handle("/auth/cli/*", cliLoginHandler)
		}
	})
	r.Handle("/*", handler)
	handler = otelhttp.NewHandler(auth.WithTrustedProxies(trustedProxies, r), "piv-pki-admin")

	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)

	srv := &http.Server{
		Addr:              cfg.adminListen,
		Handler:           handler,
		Protocols:         protos,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	if cfg.tlsCert != "" && cfg.tlsKey != "" {
		srv.TLSConfig = tlsconfig.Server(tls.RequestClientCert)
		protos.SetHTTP2(true)
	}
	return srv
}

func serveAdmin(ctx context.Context, srv *http.Server, cfg *serverConfig, log *slog.Logger, errCh chan<- error) {
	hasTLS := cfg.tlsCert != "" && cfg.tlsKey != ""
	log.InfoContext(ctx, "admin server listening", "addr", cfg.adminListen, "tls", hasTLS, "h2c", !hasTLS, "reflect", cfg.reflect, "acme", cfg.acmeEnabled, "est", cfg.estEnabled, "oidc", cfg.oidcIssuer != "")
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
