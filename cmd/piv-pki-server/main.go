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
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/smartcard-go/piv-pki/internal/api"
	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/public"
	"github.com/smartcard-go/piv-pki/internal/scheduler"
	"github.com/smartcard-go/piv-pki/web"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "piv-pki-server:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		dbPath         string
		listenAddr     string
		publicAddr     string
		tlsCert        string
		tlsKey         string
		passphraseFile string
		adminPassword  string
		mtlsHeader     string
		mtlsAllow      string
		maintainEvery  time.Duration
		showVersion    bool
	)
	flag.StringVar(&dbPath, "db", envOr("PIV_PKI_DB", "./piv-pki.db"), "SQLite database path")
	flag.StringVar(&listenAddr, "listen", envOr("PIV_PKI_LISTEN", ":8443"), "Admin API and web UI listen address")
	flag.StringVar(&publicAddr, "public-listen", envOr("PIV_PKI_PUBLIC_LISTEN", ":8080"), "Plain-HTTP CRL/AIA/OCSP listen address (empty to disable)")
	flag.StringVar(&tlsCert, "tls-cert", os.Getenv("PIV_PKI_TLS_CERT"), "TLS certificate PEM file for --listen")
	flag.StringVar(&tlsKey, "tls-key", os.Getenv("PIV_PKI_TLS_KEY"), "TLS private key PEM file for --listen")
	flag.StringVar(&passphraseFile, "passphrase-file", os.Getenv("PIV_PKI_PASSPHRASE_FILE"), "File containing CA key passphrase for unattended unlock")
	flag.StringVar(&adminPassword, "admin-password", os.Getenv("PIV_PKI_ADMIN_PASSWORD"), "Initial admin password (applied only when unconfigured)")
	flag.StringVar(&mtlsHeader, "mtls-header", os.Getenv("PIV_PKI_MTLS_HEADER"), "Reverse-proxy header holding client cert SHA-256 hex")
	flag.StringVar(&mtlsAllow, "mtls-allow", os.Getenv("PIV_PKI_MTLS_ALLOW"), "Comma-separated allowed admin client cert SHA-256 fingerprints")
	flag.DurationVar(&maintainEvery, "maintain-interval", time.Hour, "Background CRL/OCSP maintenance interval")
	flag.BoolVar(&showVersion, "version", false, "Print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Println("piv-pki-server", version)
		return nil
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	sqldb, err := db.Open(ctx, dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = sqldb.Close() }()

	engine, err := ca.New(ctx, sqldb)
	if err != nil {
		return err
	}
	defer engine.Close()

	var allowed []string
	if mtlsAllow != "" {
		allowed = strings.Split(mtlsAllow, ",")
	}
	authMgr := auth.New(engine.Queries(), auth.Options{
		MTLSHeader:     mtlsHeader,
		MTLSAllowedHex: allowed,
	})

	if adminPassword != "" {
		if configured, err := authMgr.IsConfigured(ctx); err == nil && !configured {
			if err := authMgr.SetPassword(ctx, adminPassword); err != nil {
				return fmt.Errorf("set initial admin password: %w", err)
			}
			log.Info("configured initial admin password")
		}
	}

	passphrase := os.Getenv("PIV_PKI_PASSPHRASE")
	if passphrase == "" && passphraseFile != "" {
		b, err := os.ReadFile(passphraseFile)
		if err != nil {
			return fmt.Errorf("read passphrase file: %w", err)
		}
		passphrase = strings.TrimRight(string(b), "\r\n")
	}
	if passphrase != "" && engine.IsInitialized() {
		if err := engine.Unlock(ctx, passphrase); err != nil {
			return fmt.Errorf("unlock PKI: %w", err)
		}
		log.Info("unlocked PKI keys")
	}

	go scheduler.Run(ctx, engine, maintainEvery, log)

	// Main admin mux: ConnectRPC v2 + embedded SvelteKit SPA.
	mux := http.NewServeMux()
	mux.Handle("/", web.Handler())
	apiSrv := api.New(engine, authMgr)
	adminHandler := apiSrv.Mount(mux)

	adminSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           adminHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if tlsCert != "" && tlsKey != "" {
		adminSrv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS13,
			ClientAuth: tls.RequestClientCert,
		}
	}

	errCh := make(chan error, 2)
	go func() {
		log.Info("admin server listening", "addr", listenAddr, "tls", tlsCert != "")
		var err error
		if tlsCert != "" && tlsKey != "" {
			err = adminSrv.ListenAndServeTLS(tlsCert, tlsKey)
		} else {
			err = adminSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", err)
		}
	}()

	var pubSrv *http.Server
	if publicAddr != "" {
		pubSrv = &http.Server{
			Addr:              publicAddr,
			Handler:           public.NewHandler(engine),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Info("public PKI server listening", "addr", publicAddr)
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

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
