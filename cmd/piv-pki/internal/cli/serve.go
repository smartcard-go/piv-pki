package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/spf13/cobra"
)

func (a *App) serveCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "serve the CRLs, certificate bundles and OCSP over HTTP, under the base URL's path",
		Long: "What certificates name under the base URL: publish/'s CRLs and .p7c bundles, and OCSP at ocsp, " +
			"POST or GET, answered by each issuing CA's OCSP responder from the record as it stands. The responders' " +
			"keys are opened at the start: PIV_PKI_PASSPHRASE, or asked for. Serve it over http: a relying party " +
			"checks a CRL and an OCSP response by their signatures, not by TLS.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			p, cleanup, err := a.open()
			if err != nil {
				return err
			}
			h, err := p.Handler()
			cleanup() // responder keys are open; passphrases are no longer needed
			if err != nil {
				return err
			}
			l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", a.Listen)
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
			_, _ = fmt.Fprintf(a.Err, "Serving %s at http://%s\n", p.Dir(), l.Addr())
			if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&a.Listen, "listen", ":8080", "the address to listen on (env PIV_PKI_LISTEN)")
	_ = cmd.RegisterFlagCompletionFunc("listen", completeListenAddrs)
	return cmd
}

func (a *App) ocspResponderCmd() *cobra.Command {
	var issuer string
	cmd := &cobra.Command{
		Use:   "ocsp-responder",
		Short: "issue a new OCSP responder for an issuing CA, which answers for it from then on",
		Long: "A responder's certificate lasts 90 days by default, as nothing checks it for revocation: " +
			"issue a new one before then, and restart serve.",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			p, cleanup, err := a.open()
			if err != nil {
				return err
			}
			defer cleanup()
			target := cmp.Or(issuer, p.Config().IssuingCA)
			auth, err := p.NewOCSPResponder(target)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.Out, "OCSP responder %s answers for %s, until %s.\n", auth.Name, target, auth.Certificate.NotAfter.Format(time.DateOnly))
			return err
		},
	}
	cmd.Flags().StringVar(&issuer, "issuer", "", "the issuing CA's name; the current one by default")
	_ = cmd.RegisterFlagCompletionFunc("issuer", a.completeIssuingCAs)
	return cmd
}
