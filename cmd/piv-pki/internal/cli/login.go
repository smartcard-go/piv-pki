package cli

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/browser"
	"github.com/spf13/cobra"
	"github.com/zalando/go-keyring"
)

const keyringService = "piv-pki"

type savedCredentials struct {
	Server       string    `json:"server"`
	AuthType     string    `json:"auth_type,omitempty"` // "" / "api_token" or "oidc"
	Token        string    `json:"token,omitempty"`
	OIDCIssuer   string    `json:"oidc_issuer,omitempty"`
	OIDCClientID string    `json:"oidc_client_id,omitempty"`
	AccessToken  string    `json:"access_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	IDToken      string    `json:"id_token,omitempty"`
	Expiry       time.Time `json:"expiry,omitzero"`
}

type keyringSecrets struct {
	Token        string    `json:"token,omitempty"`
	AccessToken  string    `json:"access_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	IDToken      string    `json:"id_token,omitempty"`
	Expiry       time.Time `json:"expiry,omitzero"`
}

func credentialsPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "piv-pki", "credentials.json"), nil
}

func loadSavedCredentials() (savedCredentials, error) {
	p, err := credentialsPath()
	if err != nil {
		return savedCredentials{}, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return savedCredentials{}, err
	}
	var c savedCredentials
	if err := json.Unmarshal(b, &c); err != nil {
		return savedCredentials{}, err
	}
	if c.Server != "" && c.Token == "" && c.AccessToken == "" && c.IDToken == "" {
		if raw, kErr := keyring.Get(keyringService, c.Server); kErr == nil && raw != "" {
			if strings.HasPrefix(raw, "{") {
				var sec keyringSecrets
				if jErr := json.Unmarshal([]byte(raw), &sec); jErr == nil {
					c.Token = sec.Token
					c.AccessToken = sec.AccessToken
					c.RefreshToken = sec.RefreshToken
					c.IDToken = sec.IDToken
					c.Expiry = sec.Expiry
				}
			} else {
				c.Token = raw
			}
		}
	}
	return c, nil
}

// saveCredentials stores secret tokens in the OS keyring when available and
// writes only non-secret metadata to credentials.json. On headless systems
// without an OS keyring, it falls back to writing secrets to 0600 credentials.json.
func saveCredentials(c *savedCredentials) (bool, error) {
	usedKeyring := false
	fileCreds := *c
	if c.Server != "" && (c.Token != "" || c.AccessToken != "" || c.IDToken != "" || c.RefreshToken != "") {
		secretVal := c.Token
		if c.AuthType == "oidc" {
			secBytes, mErr := json.Marshal(keyringSecrets{ //nolint:gosec // G117: intentional serialization of OIDC tokens for OS keyring
				AccessToken:  c.AccessToken,
				RefreshToken: c.RefreshToken,
				IDToken:      c.IDToken,
				Expiry:       c.Expiry,
			})
			if mErr == nil {
				secretVal = string(secBytes)
			}
		}
		if secretVal != "" {
			if err := keyring.Set(keyringService, c.Server, secretVal); err == nil {
				usedKeyring = true
				fileCreds.Token = ""
				fileCreds.AccessToken = ""
				fileCreds.RefreshToken = ""
				fileCreds.IDToken = ""
				fileCreds.Expiry = time.Time{}
			}
		}
	}
	p, err := credentialsPath()
	if err != nil {
		return usedKeyring, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return usedKeyring, err
	}
	b, err := json.MarshalIndent(fileCreds, "", "  ") //nolint:gosec // G117: intentional 0600 credentials file fallback when OS keyring is unavailable
	if err != nil {
		return usedKeyring, err
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return usedKeyring, err
	}
	return usedKeyring, nil
}

func (a *App) loginCmd() *cobra.Command {
	var noBrowser bool
	var name string
	var useOIDC bool
	var oidcIssuer string
	var oidcClientID string
	var oidcScopes string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "authenticate piv-pki CLI via browser (password, OIDC, or passkey)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if useOIDC || strings.TrimSpace(oidcIssuer) != "" {
				return a.runOIDCLogin(cmd.Context(), oidcLoginOpts{
					issuer:    oidcIssuer,
					clientID:  oidcClientID,
					scopes:    oidcScopes,
					noBrowser: noBrowser,
				})
			}
			return a.runCLILogin(cmd.Context(), name, noBrowser)
		},
	}
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "print the login URL instead of opening a browser")
	cmd.Flags().StringVar(&name, "name", "", "label for the minted API token (defaults to hostname)")
	cmd.Flags().BoolVar(&useOIDC, "oidc", false, "authenticate directly with the OIDC provider (stores access + refresh tokens and auto-refreshes)")
	cmd.Flags().StringVar(&oidcIssuer, "oidc-issuer", "", "OIDC issuer URL (auto-discovered from server when omitted)")
	cmd.Flags().StringVar(&oidcClientID, "oidc-client-id", "", "OIDC public client ID (auto-discovered from server when omitted)")
	cmd.Flags().StringVar(&oidcScopes, "oidc-scopes", "openid profile email offline_access", "space-separated OIDC scopes")
	return cmd
}

func (a *App) logoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "remove locally saved piv-pki CLI credentials",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if saved, err := loadSavedCredentials(); err == nil && saved.Server != "" {
				_ = keyring.Delete(keyringService, saved.Server)
			}
			if srv := strings.TrimRight(strings.TrimSpace(a.Server), "/"); srv != "" {
				_ = keyring.Delete(keyringService, srv)
			}
			p, err := credentialsPath()
			if err != nil {
				return err
			}
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			_, _ = fmt.Fprintln(a.Out, "Removed saved CLI credentials.")
			return nil
		},
	}
}

func (a *App) runCLILogin(ctx context.Context, name string, noBrowser bool) error {
	baseURL, err := a.serverURL()
	if err != nil {
		return err
	}
	if strings.TrimSpace(name) == "" {
		if host, hErr := os.Hostname(); hErr == nil && host != "" {
			name = host
		} else {
			name = "piv-pki-cli"
		}
	}

	stateBytes := make([]byte, 24)
	if _, err := rand.Read(stateBytes); err != nil {
		return err
	}
	state := base64.RawURLEncoding.EncodeToString(stateBytes)

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen on loopback callback: %w", err)
	}
	defer func() { _ = ln.Close() }()

	callbackURL := fmt.Sprintf("http://%s/callback", ln.Addr().String())
	q := url.Values{}
	q.Set("callback", callbackURL)
	q.Set("state", state)
	q.Set("name", name)
	loginURL := baseURL + "/auth/cli/login?" + q.Encode()

	tokenCh := make(chan string, 1)
	errCh := make(chan error, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		gotState := r.URL.Query().Get("state")
		tok := r.URL.Query().Get("token")
		if subtle.ConstantTimeCompare([]byte(gotState), []byte(state)) != 1 || tok == "" {
			http.Error(w, "invalid login callback", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body style="font-family:system-ui;background:#020617;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh"><div><h2>piv-pki CLI authenticated</h2><p>You may close this tab and return to your terminal.</p></div></body></html>`)
		select {
		case tokenCh <- tok:
		default:
		}
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if sErr := srv.Serve(ln); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			errCh <- sErr
		}
	}()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	_, _ = fmt.Fprintf(a.Out, "Open this URL to authorize piv-pki CLI:\n  %s\n", loginURL)
	if !noBrowser {
		_ = browser.OpenURL(loginURL)
	}

	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	select {
	case tok := <-tokenCh:
		usedKeyring, err := saveCredentials(&savedCredentials{Server: baseURL, Token: tok})
		if err != nil {
			return fmt.Errorf("save credentials: %w", err)
		}
		if usedKeyring {
			_, _ = fmt.Fprintf(a.Out, "Authenticated! Saved token for %s in OS keyring.\n", baseURL)
		} else {
			p, _ := credentialsPath()
			_, _ = fmt.Fprintf(a.Out, "Authenticated! Saved token for %s to %s (OS keyring unavailable)\n", baseURL, p)
		}
		return nil
	case err := <-errCh:
		return err
	case <-waitCtx.Done():
		return errors.New("timed out waiting for browser authorization")
	}
}
