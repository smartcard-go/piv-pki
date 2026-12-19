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
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

type savedCredentials struct {
	Server string `json:"server"`
	Token  string `json:"token"`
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
	return c, nil
}

func saveCredentials(c savedCredentials) error {
	p, err := credentialsPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o600)
}

func (a *App) loginCmd() *cobra.Command {
	var noBrowser bool
	var name string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "authenticate piv-pki CLI via browser (password, OIDC, or passkey)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runCLILogin(cmd.Context(), name, noBrowser)
		},
	}
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "print the login URL instead of opening a browser")
	cmd.Flags().StringVar(&name, "name", "", "label for the minted API token (defaults to hostname)")
	return cmd
}

func (a *App) logoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "remove locally saved piv-pki CLI credentials",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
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
		_ = openBrowser(ctx, loginURL)
	}

	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	select {
	case tok := <-tokenCh:
		if err := saveCredentials(savedCredentials{Server: baseURL, Token: tok}); err != nil {
			return fmt.Errorf("save credentials: %w", err)
		}
		p, _ := credentialsPath()
		_, _ = fmt.Fprintf(a.Out, "Authenticated! Saved token for %s to %s\n", baseURL, p)
		return nil
	case err := <-errCh:
		return err
	case <-waitCtx.Done():
		return errors.New("timed out waiting for browser authorization")
	}
}

func openBrowser(ctx context.Context, targetURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "open", targetURL) //nolint:gosec // targetURL is constructed from configured --server
	case "windows":
		cmd = exec.CommandContext(ctx, "cmd", "/c", "start", targetURL) //nolint:gosec // targetURL is constructed from configured --server
	default:
		cmd = exec.CommandContext(ctx, "xdg-open", targetURL) //nolint:gosec // targetURL is constructed from configured --server
	}
	return cmd.Start()
}
