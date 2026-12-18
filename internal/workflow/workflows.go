// Package workflow runs durable, retryable PIV CA workflows using Temporal.
// It supports both an embedded in-process SQLite Temporal server and an
// external Temporal cluster.
package workflow

import (
	"context"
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
)

// Activities exposes CA engine operations as Temporal activities.
type Activities struct {
	Engine *ca.Engine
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
