package workflow

import (
	"context"
	"log/slog"
	"time"

	"github.com/smartcard-go/piv-pki/internal/scheduler"
)

// Runner abstracts background workflow orchestration so piv-pki-server can
// swap between embedded Temporal, external Temporal, or the lightweight local ticker.
type Runner interface {
	Address() string
	Stop()
}

// LocalRunner implements Runner using scheduler.Run when Temporal is disabled.
type LocalRunner struct {
	cancel context.CancelFunc
}

// StartLocal runs m.Maintain on interval in a background goroutine.
func StartLocal(parent context.Context, m scheduler.Maintainer, interval time.Duration, log *slog.Logger) *LocalRunner {
	ctx, cancel := context.WithCancel(parent)
	go scheduler.Run(ctx, m, interval, log)
	return &LocalRunner{cancel: cancel}
}

// Address returns an empty string for the local ticker.
func (l *LocalRunner) Address() string { return "" }

// Stop cancels the background ticker loop.
func (l *LocalRunner) Stop() {
	if l != nil && l.cancel != nil {
		l.cancel()
	}
}
