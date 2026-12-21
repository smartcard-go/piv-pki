package workflow

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/smartcard-go/piv-pki/internal/notify"
	"github.com/smartcard-go/piv-pki/internal/scheduler"
)

// ErrNoNotifier is returned when Notify is called but no notifier is configured.
var ErrNoNotifier = errors.New("no notification channels configured")

// Runner abstracts background workflow orchestration so piv-pki-server can
// swap between embedded Temporal, external Temporal, or the lightweight local ticker.
type Runner interface {
	Address() string
	Notify(ctx context.Context, ev *notify.Event) error
	Stop()
}

// LocalRunner implements Runner using scheduler.Run when Temporal is disabled.
type LocalRunner struct {
	cancel   context.CancelFunc
	notifier notify.Notifier
}

// StartLocal runs m.Maintain on interval in a background goroutine.
func StartLocal(parent context.Context, m scheduler.Maintainer, interval time.Duration, notifier notify.Notifier, log *slog.Logger) *LocalRunner {
	ctx, cancel := context.WithCancel(parent)
	go scheduler.Run(ctx, m, interval, log)
	return &LocalRunner{cancel: cancel, notifier: notifier}
}

// Address returns an empty string for the local ticker.
func (*LocalRunner) Address() string { return "" }

// Notify sends ev directly via the configured notifier when Temporal is disabled.
func (l *LocalRunner) Notify(ctx context.Context, ev *notify.Event) error {
	if l == nil || l.notifier == nil {
		return ErrNoNotifier
	}
	return l.notifier.Send(ctx, ev)
}

// Stop cancels the background ticker loop.
func (l *LocalRunner) Stop() {
	if l != nil && l.cancel != nil {
		l.cancel()
	}
}
