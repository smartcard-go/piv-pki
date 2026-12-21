// Package notify defines a composable notification interface for PKI alerts
// (expiring certificates/cards, operational events) with generic JSON webhook
// and Slack implementations.
package notify

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Item describes a single expiring certificate, PIV card, or authority.
type Item struct {
	Kind      string `json:"kind"`
	ID        string `json:"id"`
	Subject   string `json:"subject"`
	ExpiresAt string `json:"expires_at"`
}

// Event is a structured alert payload delivered by a Notifier.
type Event struct {
	Source   string            `json:"source"`
	Title    string            `json:"title"`
	Summary  string            `json:"summary"`
	Severity string            `json:"severity"` // "info", "warning", "critical"
	SentAt   time.Time         `json:"sent_at"`
	Count    int               `json:"count"`
	Expiring []Item            `json:"expiring,omitempty"`
	Fields   map[string]string `json:"fields,omitempty"`
}

// Notifier delivers PKI alert events to an external destination.
type Notifier interface {
	Name() string
	Send(ctx context.Context, ev *Event) error
}

// DirectSender delivers targeted messages to specific recipients (e.g. direct
// per-cardholder expiry reminder emails). Implemented by *EmailNotifier.
type DirectSender interface {
	SendDirect(ctx context.Context, to []string, subject, body string) error
}

// MultiNotifier fans out each Event to multiple Notifiers and joins any errors.
type MultiNotifier struct {
	notifiers []Notifier
}

// Multi returns a Notifier combining all non-nil notifiers. If none are
// provided, it returns nil. If exactly one is provided, it returns that
// Notifier directly.
func Multi(notifiers ...Notifier) Notifier {
	var active []Notifier
	for _, n := range notifiers {
		if n != nil {
			active = append(active, n)
		}
	}
	switch len(active) {
	case 0:
		return nil
	case 1:
		return active[0]
	default:
		return &MultiNotifier{notifiers: active}
	}
}

// Name returns "multi".
func (*MultiNotifier) Name() string { return "multi" }

// Send delivers ev to every configured notifier and returns the joined errors.
func (m *MultiNotifier) Send(ctx context.Context, ev *Event) error {
	var errs []error
	for _, n := range m.notifiers {
		if err := n.Send(ctx, ev); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Name(), err))
		}
	}
	return errors.Join(errs...)
}
