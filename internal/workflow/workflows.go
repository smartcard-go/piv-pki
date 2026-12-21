// Package workflow runs durable, retryable PIV CA workflows using Temporal.
// It supports both an embedded in-process SQLite Temporal server and an
// external Temporal cluster.
package workflow

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/notify"
)

const (
	// TaskQueue is the Temporal task queue polled by piv-pki-server workers.
	TaskQueue = "piv-pki"
	// MaintainScheduleID is the Temporal schedule ID for periodic PKI maintenance.
	MaintainScheduleID = "piv-pki-maintain"
	// BackupScheduleID is the Temporal schedule ID for automated SQLite backups.
	BackupScheduleID = "piv-pki-backup"
	// AlertScheduleID is the Temporal schedule ID for expiry alerts.
	AlertScheduleID = "piv-pki-alerts"
	// AuditVerifyScheduleID is the Temporal schedule ID for periodic audit hash-chain verification.
	AuditVerifyScheduleID = "piv-pki-audit-verify"
)

// Activities exposes CA engine operations as Temporal activities.
type Activities struct {
	Engine       *ca.Engine
	DB           *sql.DB
	BackupDir    string
	BackupKeep   int
	Notifier     notify.Notifier
	AlertWebhook string // legacy fallback when Notifier is nil
	AlertWindow  time.Duration
}

func (a *Activities) resolveNotifier() (notify.Notifier, bool, error) {
	if a.Notifier != nil {
		return a.Notifier, true, nil
	}
	if a.AlertWebhook != "" {
		wh, err := notify.NewWebhook(a.AlertWebhook)
		if err != nil {
			return nil, false, err
		}
		return wh, true, nil
	}
	return nil, false, nil
}

// Maintain prunes expired sessions, rotates expiring OCSP responder certs,
// and re-signs CRLs past 2/3 of their validity window.
func (a *Activities) Maintain(ctx context.Context) error {
	return a.Engine.Maintain(ctx)
}

// RegenerateCRLs re-signs full CRLs for all online CA authorities.
func (a *Activities) RegenerateCRLs(ctx context.Context, actor string) error {
	return a.Engine.RegenerateCRLs(ctx, actor)
}

// RotateOCSP rotates the delegated OCSP responder certificate for issuerName.
func (a *Activities) RotateOCSP(ctx context.Context, issuerName, actor string) error {
	_, err := a.Engine.RotateOCSPResponder(ctx, issuerName, actor)
	return err
}

// Backup writes a consistent 0600 online SQLite snapshot and prunes old backups.
func (a *Activities) Backup(ctx context.Context) error {
	if a.BackupDir == "" || a.DB == nil {
		return nil
	}
	name := "piv-pki-backup-" + time.Now().UTC().Format("20060102T150405Z") + ".db"
	dest := filepath.Join(a.BackupDir, name)
	if err := a.Engine.Backup(ctx, a.DB, dest); err != nil {
		return err
	}
	return ca.PruneBackups(a.BackupDir, a.BackupKeep)
}

// AlertExpiring checks for certificates and PIV cards expiring within
// AlertWindow and delivers an alert through the configured Notifier.
func (a *Activities) AlertExpiring(ctx context.Context) error {
	n, ok, err := a.resolveNotifier()
	if err != nil || !ok {
		return err
	}
	items, err := a.Engine.ExpiringItems(ctx, a.AlertWindow)
	if err != nil || len(items) == 0 {
		return err
	}
	notifyItems := make([]notify.Item, 0, len(items))
	for _, it := range items {
		notifyItems = append(notifyItems, notify.Item{
			Kind:      it.Kind,
			ID:        it.ID,
			Subject:   it.Label,
			ExpiresAt: it.ExpiresAt,
		})
	}
	ev := &notify.Event{
		Source:   "piv-pki",
		Title:    fmt.Sprintf("piv-pki: %d item(s) expiring soon", len(items)),
		Summary:  fmt.Sprintf("%d certificate(s) or PIV card(s) expire within %s.", len(items), a.AlertWindow),
		Severity: "warning",
		SentAt:   time.Now().UTC(),
		Count:    len(items),
		Expiring: notifyItems,
	}
	return n.Send(ctx, ev)
}

// VerifyAuditChain verifies the SHA-256 hash chain over audit_logs and sends a
// critical alert through the configured Notifier if tampering is detected.
func (a *Activities) VerifyAuditChain(ctx context.Context) error {
	rep, err := a.Engine.VerifyAuditChain(ctx)
	if err != nil {
		return err
	}
	if rep.Valid {
		return nil
	}
	n, ok, nErr := a.resolveNotifier()
	if nErr != nil || !ok {
		return fmt.Errorf("audit chain integrity failure at id %d: %s", rep.BrokenAtID, rep.Message)
	}
	ev := &notify.Event{
		Source:   "piv-pki",
		Title:    "piv-pki: CRITICAL audit log integrity failure",
		Summary:  fmt.Sprintf("Audit hash chain verification failed at entry #%d: %s", rep.BrokenAtID, rep.Message),
		Severity: "critical",
		SentAt:   time.Now().UTC(),
		Count:    1,
	}
	return n.Send(ctx, ev)
}

// Notify delivers an arbitrary alert event through the configured Notifier.
func (a *Activities) Notify(ctx context.Context, ev *notify.Event) error {
	n, ok, err := a.resolveNotifier()
	if err != nil || !ok {
		return err
	}
	return n.Send(ctx, ev)
}

func defaultActivityOptions() workflow.ActivityOptions {
	return workflow.ActivityOptions{
		StartToCloseTimeout: 2 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    5 * time.Second,
			BackoffCoefficient: 2.0,
			MaximumInterval:    5 * time.Minute,
			MaximumAttempts:    6,
		},
	}
}

// MaintainWorkflow runs periodic PKI maintenance with automatic retries.
func MaintainWorkflow(ctx workflow.Context) error {
	ctx = workflow.WithActivityOptions(ctx, defaultActivityOptions())
	var a *Activities
	return workflow.ExecuteActivity(ctx, a.Maintain).Get(ctx, nil)
}

// RegenerateCRLsWorkflow durably re-signs all CRLs with retries on transient failure.
func RegenerateCRLsWorkflow(ctx workflow.Context, actor string) error {
	ctx = workflow.WithActivityOptions(ctx, defaultActivityOptions())
	var a *Activities
	return workflow.ExecuteActivity(ctx, a.RegenerateCRLs, actor).Get(ctx, nil)
}

// RotateOCSPWorkflow durably rotates an issuer's delegated OCSP responder cert.
func RotateOCSPWorkflow(ctx workflow.Context, issuerName, actor string) error {
	ctx = workflow.WithActivityOptions(ctx, defaultActivityOptions())
	var a *Activities
	return workflow.ExecuteActivity(ctx, a.RotateOCSP, issuerName, actor).Get(ctx, nil)
}

// BackupWorkflow runs automated online SQLite backups with retries.
func BackupWorkflow(ctx workflow.Context) error {
	ctx = workflow.WithActivityOptions(ctx, defaultActivityOptions())
	var a *Activities
	return workflow.ExecuteActivity(ctx, a.Backup).Get(ctx, nil)
}

// AlertExpiringWorkflow checks for expiring certs/cards and notifies via Notifier.
func AlertExpiringWorkflow(ctx workflow.Context) error {
	ctx = workflow.WithActivityOptions(ctx, defaultActivityOptions())
	var a *Activities
	return workflow.ExecuteActivity(ctx, a.AlertExpiring).Get(ctx, nil)
}

// AuditVerifyWorkflow durably verifies the SHA-256 audit log hash chain and
// alerts on tampering.
func AuditVerifyWorkflow(ctx workflow.Context) error {
	ctx = workflow.WithActivityOptions(ctx, defaultActivityOptions())
	var a *Activities
	return workflow.ExecuteActivity(ctx, a.VerifyAuditChain).Get(ctx, nil)
}

// NotifyWorkflow durably delivers a notification event with automatic retries.
func NotifyWorkflow(ctx workflow.Context, ev *notify.Event) error {
	ctx = workflow.WithActivityOptions(ctx, defaultActivityOptions())
	var a *Activities
	return workflow.ExecuteActivity(ctx, a.Notify, ev).Get(ctx, nil)
}
