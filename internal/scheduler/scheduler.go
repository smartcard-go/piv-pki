// Package scheduler runs periodic maintenance in piv-pki-server:
//   - Re-signs CRLs when less than 1/3 of their validity remains
//   - Rotates delegated OCSP responder certificates when < 15 days remain
//   - Cleans up expired admin sessions
package scheduler

import (
	"context"
	"log/slog"
	"time"
)

// Maintainer is implemented by *ca.Engine.
type Maintainer interface {
	Maintain(ctx context.Context) error
}

// Run invokes m.Maintain immediately and then on every interval until ctx ends.
func Run(ctx context.Context, m Maintainer, interval time.Duration, log *slog.Logger) {
	if interval <= 0 {
		interval = time.Hour
	}
	if log == nil {
		log = slog.Default()
	}
	tick := func() {
		if err := m.Maintain(ctx); err != nil {
			log.WarnContext(ctx, "scheduled PKI maintenance failed", "err", err)
		}
	}
	tick()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		}
	}
}
