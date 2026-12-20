package telemetry_test

import (
	"context"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/smartcard-go/piv-pki/internal/telemetry"
)

func TestOTelMetricsCollection(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	p, err := telemetry.Init(t.Context(), telemetry.Config{
		ServiceName:    "piv-pki-test",
		ServiceVersion: "0.10.1",
		MetricReader:   reader,
	})
	if err != nil {
		t.Fatalf("telemetry.Init: %v", err)
	}
	t.Cleanup(func() { _ = p.Shutdown(context.Background()) })

	reg, err := telemetry.RegisterPKIStateMetrics(func(_ context.Context) (telemetry.PKIStateSnapshot, error) {
		return telemetry.PKIStateSnapshot{
			Unlocked:     true,
			Authorities:  2,
			Cardholders:  3,
			Cards:        4,
			ActiveCards:  3,
			Certificates: 12,
			RevokedCerts: 1,
			ExpiringSoon: 2,
			EscrowedKeys: 3,
		}, nil
	})
	if err != nil {
		t.Fatalf("RegisterPKIStateMetrics: %v", err)
	}
	t.Cleanup(func() { _ = reg.Unregister() })

	ctx, span := telemetry.StartSpan(t.Context(), "test.issue")
	telemetry.RecordCertIssued(ctx, "9A", "P-256", "piv", 15*time.Millisecond)
	telemetry.RecordCertRevoked(ctx, "keyCompromise")
	telemetry.RecordSSHCertIssued(ctx, "ssh-user-ca", "user")
	telemetry.RecordOCSPRequest(ctx, "good", 2*time.Millisecond)
	telemetry.RecordCRLGenerated(ctx, "issuing", false)
	telemetry.RecordAuthEvent(ctx, "oidc", "success")
	span.End()

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("reader.Collect: %v", err)
	}
	seen := make(map[string]bool)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			seen[m.Name] = true
		}
	}
	for _, want := range []string{
		"pivpki.certificates.issued",
		"pivpki.certificates.revoked",
		"pivpki.ssh.certificates.issued",
		"pivpki.ocsp.requests",
		"pivpki.ocsp.duration",
		"pivpki.crl.generated",
		"pivpki.auth.events",
		"pivpki.ca.unlocked",
		"pivpki.certificates.total",
		"pivpki.certificates.expiring_soon",
	} {
		if !seen[want] {
			t.Errorf("OTel ResourceMetrics missing %q", want)
		}
	}
}
