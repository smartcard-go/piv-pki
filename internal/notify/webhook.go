package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// WebhookOption configures a WebhookNotifier.
type WebhookOption func(*WebhookNotifier)

// WithWebhookSecret enables HMAC-SHA256 payload signing via the
// X-PIV-PKI-Signature-256 header ("sha256=<hex>").
func WithWebhookSecret(secret string) WebhookOption {
	return func(w *WebhookNotifier) { w.secret = secret }
}

// WithWebhookHTTPClient overrides the HTTP client used by WebhookNotifier.
func WithWebhookHTTPClient(hc *http.Client) WebhookOption {
	return func(w *WebhookNotifier) {
		if hc != nil {
			w.client = hc
		}
	}
}

// WebhookNotifier POSTs JSON Event payloads to an HTTP(S) webhook URL
// (compatible with generic webhooks, ntfy, Discord, etc.).
type WebhookNotifier struct {
	url    string
	secret string
	client *http.Client
}

// NewWebhook constructs a WebhookNotifier targeting rawURL.
func NewWebhook(rawURL string, opts ...WebhookOption) (*WebhookNotifier, error) {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return nil, errors.New("webhook URL is required")
	}
	w := &WebhookNotifier{
		url:    u,
		client: &http.Client{Timeout: 15 * time.Second},
	}
	for _, opt := range opts {
		opt(w)
	}
	return w, nil
}

// Name returns "webhook".
func (*WebhookNotifier) Name() string { return "webhook" }

// Send POSTs ev as JSON to the configured webhook URL.
func (w *WebhookNotifier) Send(ctx context.Context, ev *Event) error {
	payload, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal webhook payload: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if ev.Title != "" {
		req.Header.Set("Title", ev.Title)
	}
	if w.secret != "" {
		mac := hmac.New(sha256.New, []byte(w.secret))
		_, _ = mac.Write(payload)
		req.Header.Set("X-PIV-PKI-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return fmt.Errorf("post webhook: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook HTTP %d", resp.StatusCode)
	}
	return nil
}
