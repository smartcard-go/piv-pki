package cli

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestServe(t *testing.T) {
	dir := newTestPKI(t)
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listening is not permitted here: %v", err)
	}
	addr := l.Addr().String()
	_ = l.Close()

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		app := &App{Out: io.Discard, Err: io.Discard}
		cmd := app.NewRootCmd() //nolint:contextcheck // Cobra binds ctx via ExecuteContext
		cmd.SetArgs([]string{"--dir", dir, "serve", "--listen", addr})
		done <- cmd.ExecuteContext(ctx)
	}()
	url := "http://" + addr + "/piv/root.p7c"
	var resp *http.Response
	for range 100 {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err = http.DefaultClient.Do(r); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if resp == nil {
		cancel()
		t.Fatalf("serve did not answer: %v", <-done)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/pkcs7-mime" {
		t.Errorf("%s: %s, %q", url, resp.Status, resp.Header.Get("Content-Type"))
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("serve stopped with %v", err)
	}
}

func TestOCSPResponderCommand(t *testing.T) {
	dir := newTestPKI(t)
	out, code := pivPKI(t, "--dir", dir, "ca", "ocsp-responder")
	if code == 0 || !strings.Contains(out, "today's already") {
		t.Errorf("a second responder today exits %d: %s", code, out)
	}
}
