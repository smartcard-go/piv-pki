// Package workflow runs durable, retryable PIV CA workflows using Temporal.
// It supports both an embedded in-process SQLite Temporal server and an
// external Temporal cluster.
package workflow

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/smartcard-go/piv-pki/internal/ca"
)

const (
	// TaskQueue is the Temporal task queue polled by piv-pki-server workers.
	TaskQueue = "piv-pki"
	// MaintainScheduleID is the Temporal schedule ID for periodic PKI maintenance.
	MaintainScheduleID = "piv-pki-maintain"
	// BackupScheduleID is the Temporal schedule ID for automated SQLite backups.
	BackupScheduleID = "piv-pki-backup"
	// AlertScheduleID is the Temporal schedule ID for expiry webhook alerts.
	AlertScheduleID = "piv-pki-alerts"
)

// Activities exposes CA engine operations as Temporal activities.
type Activities struct {
	Engine       *ca.Engine
	DB           *sql.DB
	BackupDir    string
	BackupKeep   int
	AlertWebhook string
	AlertWindow  time.Duration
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
// AlertWindow and POSTs a JSON summary to AlertWebhook.
func (a *Activities) AlertExpiring(ctx context.Context) error {
	if a.AlertWebhook == "" {
		return nil
	}
	items, err := a.Engine.ExpiringItems(ctx, a.AlertWindow)
	if err != nil || len(items) == 0 {
		return err
	}
	payload, err := json.Marshal(map[string]any{
		"source":   "piv-pki",
		"count":    len(items),
		"expiring": items,
		"sent_at":  time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.AlertWebhook, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Title", fmt.Sprintf("piv-pki: %d item(s) expiring soon", len(items)))
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("alert webhook: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("alert webhook HTTP %d", resp.StatusCode)
	}
	return nil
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

// AlertExpiringWorkflow checks for expiring certs/cards and notifies via webhook.
func AlertExpiringWorkflow(ctx workflow.Context) error {
	ctx = workflow.WithActivityOptions(ctx, defaultActivityOptions())
	var a *Activities
	return workflow.ExecuteActivity(ctx, a.AlertExpiring).Get(ctx, nil)
}
