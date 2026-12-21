package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/slack-go/slack"
)

func TestWebhookNotifier(t *testing.T) {
	var gotBody []byte
	var gotSig string
	var gotTitle string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-PIV-PKI-Signature-256")
		gotTitle = r.Header.Get("Title")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	const secret = "super-secret-signing-key"
	n, err := NewWebhook(srv.URL, WithWebhookSecret(secret), WithWebhookHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewWebhook: %v", err)
	}

	ev := &Event{
		Source:   "piv-pki",
		Title:    "piv-pki: 1 item(s) expiring soon",
		Summary:  "1 certificate expiring within 14d",
		Severity: "warning",
		SentAt:   time.Now().UTC(),
		Count:    1,
		Expiring: []Item{{Kind: "certificate", ID: "42", Subject: "CN=alice", ExpiresAt: "2027-01-01T00:00:00Z"}},
	}
	if err := n.Send(t.Context(), ev); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if gotTitle != ev.Title {
		t.Fatalf("Title header = %q, want %q", gotTitle, ev.Title)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("Signature = %q, want %q", gotSig, wantSig)
	}
}

func TestSlackWebhookAndBotNotifiers(t *testing.T) {
	var webhookPayload map[string]any
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&webhookPayload)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(whSrv.Close)

	var botChannel string
	var botBlocks string
	botSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		botChannel = r.FormValue("channel")
		botBlocks = r.FormValue("blocks")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"channel":"C123","ts":"12345.6789"}`))
	}))
	t.Cleanup(botSrv.Close)

	whNotifier, err := NewSlackWebhook(whSrv.URL, whSrv.Client())
	if err != nil {
		t.Fatalf("NewSlackWebhook: %v", err)
	}
	botNotifier, err := NewSlackBot("xoxb-test-token", "#pki-alerts", slack.OptionAPIURL(botSrv.URL+"/"), slack.OptionHTTPClient(botSrv.Client()))
	if err != nil {
		t.Fatalf("NewSlackBot: %v", err)
	}

	multi := Multi(whNotifier, botNotifier)
	ev := &Event{
		Source:   "piv-pki",
		Title:    "piv-pki: 1 item(s) expiring soon",
		Summary:  "Certificates or PIV cards expiring soon.",
		Severity: "warning",
		SentAt:   time.Now().UTC(),
		Count:    1,
		Expiring: []Item{{Kind: "card", ID: "uuid-1", Subject: "Alice", ExpiresAt: "2027-01-01T00:00:00Z"}},
	}
	if err := multi.Send(t.Context(), ev); err != nil {
		t.Fatalf("Multi.Send: %v", err)
	}
	if webhookPayload == nil || webhookPayload["text"] == "" {
		t.Fatalf("expected Slack webhook payload, got %#v", webhookPayload)
	}
	if botChannel != "#pki-alerts" || !strings.Contains(botBlocks, "uuid-1") {
		t.Fatalf("unexpected Slack bot request: channel=%q blocks=%q", botChannel, botBlocks)
	}
}
