package workflow_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"

	"github.com/smartcard-go/piv-pki/internal/workflow"
)

func TestMaintainWorkflowRetriesOnTransientError(t *testing.T) {
	var s testsuite.WorkflowTestSuite
	env := s.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(workflow.MaintainWorkflow)

	var attempts atomic.Int32
	var a *workflow.Activities
	env.OnActivity(a.Maintain, mock.Anything).Return(func(_ context.Context) error {
		if attempts.Add(1) < 3 {
			return errors.New("transient locked error")
		}
		return nil
	})

	env.ExecuteWorkflow(workflow.MaintainWorkflow)
	if !env.IsWorkflowCompleted() {
		t.Fatal("expected workflow to complete")
	}
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("unexpected workflow error: %v", err)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("expected 3 attempts, got %d", got)
	}
}
