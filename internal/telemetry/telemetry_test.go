package telemetry_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/piv-pki/internal/telemetry"
)

func TestPrometheusMetricsExport(t *testing.T) {
	p, err := telemetry.Init(t.Context(), telemetry.Config{
		ServiceName:    "piv-pki-test",
		ServiceVersion: "0.10.0",
		Prometheus:     true,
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

	h := p.MetricsHandler()
	if h == nil {
		t.Fatal("expected non-nil Prometheus MetricsHandler")
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"pivpki_certificates_issued_total",
		"pivpki_certificates_revoked_total",
		"pivpki_ssh_certificates_issued_total",
		"pivpki_ocsp_requests_total",
		"pivpki_crl_generated_total",
		"pivpki_auth_events_total",
		"pivpki_ca_unlocked 1",
		"pivpki_certificates_total 12",
		"pivpki_certificates_expiring_soon 2",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q", want)
		}
	}
}
