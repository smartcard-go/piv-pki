package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/urfave/cli/v3"
)

func serveCommand() *cli.Command {
	return &cli.Command{
		Name:  "serve",
		Usage: "serve the CRLs, certificate bundles and OCSP over HTTP, under the base URL's path",
		Description: "What certificates name under the base URL: publish/'s CRLs and .p7c bundles, and OCSP at ocsp, " +
			"POST or GET, answered by each issuing CA's OCSP responder from the record as it stands. The responders' " +
			"keys are opened at the start: PIV_PKI_PASSPHRASE, or asked for. Serve it over http: a relying party " +
			"checks a CRL and an OCSP response by their signatures, not by TLS.",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "listen", Value: ":8080", Usage: "the `ADDRESS` to listen on", Sources: cli.EnvVars("PIV_PKI_LISTEN")},
		},
		Action: serve,
	}
}

func serve(ctx context.Context, cmd *cli.Command) error {
	p, cleanup, err := open(cmd)
	if err != nil {
		return err
	}
	h, err := p.Handler()
	cleanup() // responder keys are open; passphrases are no longer needed
	if err != nil {
		return err
	}
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cmd.String("listen"))
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	stop := context.AfterFunc(ctx, func() {
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	})
	defer stop()
	_, _ = fmt.Fprintf(cmd.Root().ErrWriter, "Serving %s at http://%s\n", p.Dir(), l.Addr())
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func ocspResponderCommand() *cli.Command {
	return &cli.Command{
		Name:  "ocsp-responder",
		Usage: "issue a new OCSP responder for an issuing CA, which answers for it from then on",
		Description: "A responder's certificate lasts 90 days by default, as nothing checks it for revocation: " +
			"issue a new one before then, and restart serve.",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "issuer", Usage: "the issuing CA's `NAME`; the current one by default"},
		},
		Action: func(_ context.Context, cmd *cli.Command) error {
			p, cleanup, err := open(cmd)
			if err != nil {
				return err
			}
			defer cleanup()
			issuer := cmd.String("issuer")
			if issuer == "" {
				issuer = p.Config().IssuingCA
			}
			a, err := p.NewOCSPResponder(issuer)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.Root().Writer, "OCSP responder %s answers for %s, until %s.\n", a.Name, issuer, a.Certificate.NotAfter.Format(time.DateOnly))
			return err
		},
	}
}
