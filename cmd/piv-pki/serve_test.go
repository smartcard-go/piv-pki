package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// serve serves the PKI on a free port, and answers what it publishes.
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
		app := newApp(io.Discard, io.Discard)
		done <- app.Run(ctx, []string{"piv-pki", "--dir", dir, "serve", "--listen", addr})
	}()
	url := "http://" + addr + "/piv/root.p7c" // newTestPKI's base URL's path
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
	// init made today's: one more today is refused, as it would take its name.
	if code == 0 || !strings.Contains(out, "today's already") {
		t.Errorf("a second responder today exits %d: %s", code, out)
	}
}
