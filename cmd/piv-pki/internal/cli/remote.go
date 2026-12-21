package cli

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	connect "connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/piv"
	"github.com/spf13/cobra"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/gen/go/pivpki/v1/pivpkiv1connect"
	"github.com/smartcard-go/piv-pki/internal/tlsconfig"
)

func (a *App) serverURL() (string, error) {
	u := strings.TrimSpace(a.Server)
	if u == "" {
		u = strings.TrimSpace(os.Getenv("PIV_PKI_SERVER"))
	}
	if u == "" {
		if creds, err := loadSavedCredentials(); err == nil {
			u = strings.TrimSpace(creds.Server)
		}
	}
	if u == "" {
		return "", clierr.Usage("set --server, PIV_PKI_SERVER, or run `piv-pki login --server <url>`")
	}
	return strings.TrimRight(u, "/"), nil
}

func (a *App) httpClient() *http.Client {
	baseTr, ok := http.DefaultTransport.(*http.Transport)
	var trHTTP *http.Transport
	if ok {
		trHTTP = baseTr.Clone()
	} else {
		trHTTP = &http.Transport{}
	}
	trHTTP.TLSClientConfig = tlsconfig.Client(a.Insecure)
	return &http.Client{Transport: trHTTP, Timeout: 30 * time.Second}
}

func (a *App) authToken(ctx context.Context) string {
	if a.Token != "" {
		return a.Token
	}
	if tok := os.Getenv("PIV_PKI_TOKEN"); tok != "" {
		return tok
	}
	creds, err := loadSavedCredentials()
	if err != nil {
		return ""
	}
	if creds.AuthType == "oidc" {
		if creds.RefreshToken != "" && (creds.Expiry.IsZero() || time.Until(creds.Expiry) < time.Minute) {
			refreshCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			if refreshed, rErr := refreshOIDCCredentials(refreshCtx, a.httpClient(), &creds); rErr == nil {
				creds = refreshed
			}
		}
		if creds.IDToken != "" {
			return creds.IDToken
		}
		return creds.AccessToken
	}
	return creds.Token
}

func (a *App) rpcClient(useAuth bool) (*connect.Client, error) {
	baseURL, err := a.serverURL()
	if err != nil {
		return nil, err
	}
	hc := a.httpClient()
	tr := connecthttp.NewTransport(hc, baseURL)
	if !useAuth {
		return connect.NewClient(tr), nil
	}
	return connect.NewClient(tr, func(next connect.ClientFunc) connect.ClientFunc {
		return func(ctx context.Context, spec connect.Spec) (connect.ClientStream, error) {
			if tok := a.authToken(ctx); tok != "" {
				ctx, ci := connect.NewClientContext(ctx)
				ci.RequestHeader().Set("Authorization", "Bearer "+tok)
				return next(ctx, spec)
			}
			return next(ctx, spec)
		}
	}), nil
}

func authenticateAdmin(ctx context.Context, card *piv.Card, key []byte, alg piv.Algorithm) error {
	algs := []piv.Algorithm{alg}
	if alg == 0 {
		switch len(key) {
		case 16:
			algs = []piv.Algorithm{piv.AES128}
		case 24:
			algs = []piv.Algorithm{piv.AES192, piv.TripleDES}
		case 32:
			algs = []piv.Algorithm{piv.AES256}
		default:
			return fmt.Errorf("admin key must be 16, 24, or 32 bytes (got %d)", len(key))
		}
	}
	var last error
	for _, a := range algs {
		err := card.AuthenticateAdministrator(ctx, a, key)
		if err == nil {
			return nil
		}
		last = err
	}
	return last
}

func (a *App) statusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "show remote piv-pki-server status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			ac := pivpkiv1connect.NewAuthServiceClient(cc)
			st, err := ac.Status(cmd.Context(), &v1.Empty{})
			if err != nil {
				return err
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Row("Admin configured", strconv.FormatBool(st.GetAdminConfigured()))
			s.Row("Authenticated", strconv.FormatBool(st.GetAuthenticated()))
			if st.GetSubject() != "" {
				s.Row("Subject", st.GetSubject())
			}
			s.Row("PKI initialized", strconv.FormatBool(st.GetPkiInitialized()))
			s.Row("PKI unlocked", strconv.FormatBool(st.GetPkiUnlocked()))
			return s.Flush()
		},
	}
}

func (a *App) cardCmd() *cobra.Command {
	c := &cobra.Command{Use: "card", Short: "manage cards on piv-pki-server"}
	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "list cards",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			resp, err := pivpkiv1connect.NewCardServiceClient(cc).ListCards(cmd.Context(), &v1.ListCardsRequest{})
			if err != nil {
				return err
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Header("UUID", "Cardholder", "Label", "Status", "Expires")
			for _, card := range resp.GetCards() {
				s.Row(card.GetCardUuid(), card.GetCardholderName(), card.GetLabel(), card.GetStatus(), card.GetExpiresAt())
			}
			return s.Flush()
		},
	})
	c.AddCommand(a.cardMgmtKeyCmd())
	return c
}

func (a *App) notifyCmd() *cobra.Command {
	c := &cobra.Command{Use: "notify", Short: "test server notification channels (webhook / Slack)"}
	c.AddCommand(&cobra.Command{
		Use:   "test",
		Short: "dispatch a test alert through the server's configured notifiers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			if _, err := pivpkiv1connect.NewPKIServiceClient(cc).SendTestNotification(cmd.Context(), &v1.Empty{}); err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Dispatched test notification.")
			return nil
		},
	})
	return c
}
