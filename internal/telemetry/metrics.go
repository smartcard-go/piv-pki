package telemetry

import (
	"context"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

const instrumentationName = "github.com/smartcard-go/piv-pki"

type instruments struct {
	certsIssued         metric.Int64Counter
	certsRevoked        metric.Int64Counter
	sshCertsIssued      metric.Int64Counter
	sshCertsRevoked     metric.Int64Counter
	enrollmentsDone     metric.Int64Counter
	ocspRequests        metric.Int64Counter
	crlsGenerated       metric.Int64Counter
	authEvents          metric.Int64Counter
	caSignDuration      metric.Float64Histogram
	ocspRequestDuration metric.Float64Histogram
}

var (
	instMu sync.RWMutex
	inst   *instruments
)

func initInstruments(mp metric.MeterProvider) {
	m := mp.Meter(instrumentationName)
	var i instruments
	i.certsIssued, _ = m.Int64Counter("pivpki.certificates.issued",
		metric.WithDescription("Total X.509 certificates issued by the CA"))
	i.certsRevoked, _ = m.Int64Counter("pivpki.certificates.revoked",
		metric.WithDescription("Total X.509 certificates revoked"))
	i.sshCertsIssued, _ = m.Int64Counter("pivpki.ssh.certificates.issued",
		metric.WithDescription("Total OpenSSH certificates signed by the SSH CA"))
	i.sshCertsRevoked, _ = m.Int64Counter("pivpki.ssh.certificates.revoked",
		metric.WithDescription("Total OpenSSH certificates revoked"))
	i.enrollmentsDone, _ = m.Int64Counter("pivpki.enrollments.completed",
		metric.WithDescription("Total PIV card enrollments completed"))
	i.ocspRequests, _ = m.Int64Counter("pivpki.ocsp.requests",
		metric.WithDescription("Total OCSP responder requests handled"))
	i.crlsGenerated, _ = m.Int64Counter("pivpki.crl.generated",
		metric.WithDescription("Total CRLs and Delta CRLs generated"))
	i.authEvents, _ = m.Int64Counter("pivpki.auth.events",
		metric.WithDescription("Total authentication events across password, OIDC, passkey, and CLI login"))
	i.caSignDuration, _ = m.Float64Histogram("pivpki.ca.sign.duration",
		metric.WithDescription("Duration of CA certificate signing operations"),
		metric.WithUnit("s"))
	i.ocspRequestDuration, _ = m.Float64Histogram("pivpki.ocsp.duration",
		metric.WithDescription("Duration of OCSP responder requests"),
		metric.WithUnit("s"))

	instMu.Lock()
	inst = &i
	instMu.Unlock()
}

func currentInst() *instruments {
	instMu.RLock()
	i := inst
	instMu.RUnlock()
	return i
}

// StartSpan starts a new OpenTelemetry span on the global piv-pki tracer.
func StartSpan(ctx context.Context, name string, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	return otel.Tracer(instrumentationName).Start(ctx, name, trace.WithAttributes(attrs...))
}

// RecordCertIssued records an X.509 certificate issuance event and optional duration.
func RecordCertIssued(ctx context.Context, kind, algorithm, source string, dur time.Duration) {
	i := currentInst()
	if i == nil {
		return
	}
	attrs := metric.WithAttributes(
		attribute.String("kind", kind),
		attribute.String("algorithm", algorithm),
		attribute.String("source", source),
	)
	i.certsIssued.Add(ctx, 1, attrs)
	if dur > 0 {
		i.caSignDuration.Record(ctx, dur.Seconds(), metric.WithAttributes(attribute.String("kind", kind)))
	}
}

// RecordCertRevoked records an X.509 certificate revocation.
func RecordCertRevoked(ctx context.Context, reason string) {
	if i := currentInst(); i != nil {
		i.certsRevoked.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", reason)))
	}
}

// RecordSSHCertIssued records an SSH certificate issuance.
func RecordSSHCertIssued(ctx context.Context, caName, certType string) {
	if i := currentInst(); i != nil {
		i.sshCertsIssued.Add(ctx, 1, metric.WithAttributes(
			attribute.String("ca", caName),
			attribute.String("cert_type", certType),
		))
	}
}

// RecordSSHCertRevoked records an SSH certificate revocation.
func RecordSSHCertRevoked(ctx context.Context) {
	if i := currentInst(); i != nil {
		i.sshCertsRevoked.Add(ctx, 1)
	}
}

// RecordEnrollmentCompleted records a PIV card enrollment completion outcome.
func RecordEnrollmentCompleted(ctx context.Context, outcome string) {
	if i := currentInst(); i != nil {
		i.enrollmentsDone.Add(ctx, 1, metric.WithAttributes(attribute.String("outcome", outcome)))
	}
}

// RecordOCSPRequest records an OCSP request outcome and latency.
func RecordOCSPRequest(ctx context.Context, status string, dur time.Duration) {
	i := currentInst()
	if i == nil {
		return
	}
	i.ocspRequests.Add(ctx, 1, metric.WithAttributes(attribute.String("status", status)))
	i.ocspRequestDuration.Record(ctx, dur.Seconds())
}

// RecordCRLGenerated records a CRL or Delta CRL generation event.
func RecordCRLGenerated(ctx context.Context, issuer string, isDelta bool) {
	if i := currentInst(); i != nil {
		i.crlsGenerated.Add(ctx, 1, metric.WithAttributes(
			attribute.String("issuer", issuer),
			attribute.Bool("delta", isDelta),
		))
	}
}

// RecordAuthEvent records an authentication event (password, oidc, webauthn, cli_login).
func RecordAuthEvent(ctx context.Context, method, outcome string) {
	if i := currentInst(); i != nil {
		i.authEvents.Add(ctx, 1, metric.WithAttributes(
			attribute.String("method", method),
			attribute.String("outcome", outcome),
		))
	}
}

// PKIStateSnapshot holds point-in-time inventory counts exposed as OTel gauges.
type PKIStateSnapshot struct {
	Unlocked     bool
	Authorities  int64
	Cardholders  int64
	Cards        int64
	ActiveCards  int64
	Certificates int64
	RevokedCerts int64
	ExpiringSoon int64
	EscrowedKeys int64
}

// RegisterPKIStateMetrics registers observable gauges reporting current CA state and inventory.
func RegisterPKIStateMetrics(fn func(ctx context.Context) (PKIStateSnapshot, error)) (metric.Registration, error) {
	m := otel.GetMeterProvider().Meter(instrumentationName)

	gUnlocked, err := m.Int64ObservableGauge("pivpki.ca.unlocked", metric.WithDescription("1 if CA private keys are unlocked, 0 if locked"))
	if err != nil {
		return nil, err
	}
	gAuths, err := m.Int64ObservableGauge("pivpki.authorities.total", metric.WithDescription("Total configured certificate authorities"))
	if err != nil {
		return nil, err
	}
	gHolders, err := m.Int64ObservableGauge("pivpki.cardholders.total", metric.WithDescription("Total registered cardholders"))
	if err != nil {
		return nil, err
	}
	gCards, err := m.Int64ObservableGauge("pivpki.cards.total", metric.WithDescription("Total PIV cards"))
	if err != nil {
		return nil, err
	}
	gActiveCards, err := m.Int64ObservableGauge("pivpki.cards.active", metric.WithDescription("Total active PIV cards"))
	if err != nil {
		return nil, err
	}
	gCerts, err := m.Int64ObservableGauge("pivpki.certificates.total", metric.WithDescription("Total issued X.509 certificates"))
	if err != nil {
		return nil, err
	}
	gRevoked, err := m.Int64ObservableGauge("pivpki.certificates.revoked.total", metric.WithDescription("Total revoked X.509 certificates"))
	if err != nil {
		return nil, err
	}
	gExpiring, err := m.Int64ObservableGauge("pivpki.certificates.expiring_soon", metric.WithDescription("Active X.509 certificates expiring within 30 days"))
	if err != nil {
		return nil, err
	}
	gEscrowed, err := m.Int64ObservableGauge("pivpki.escrowed_keys.total", metric.WithDescription("Total escrowed 9D key management keys"))
	if err != nil {
		return nil, err
	}

	return m.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		snap, err := fn(ctx)
		if err != nil {
			return err
		}
		var unlocked int64
		if snap.Unlocked {
			unlocked = 1
		}
		o.ObserveInt64(gUnlocked, unlocked)
		o.ObserveInt64(gAuths, snap.Authorities)
		o.ObserveInt64(gHolders, snap.Cardholders)
		o.ObserveInt64(gCards, snap.Cards)
		o.ObserveInt64(gActiveCards, snap.ActiveCards)
		o.ObserveInt64(gCerts, snap.Certificates)
		o.ObserveInt64(gRevoked, snap.RevokedCerts)
		o.ObserveInt64(gExpiring, snap.ExpiringSoon)
		o.ObserveInt64(gEscrowed, snap.EscrowedKeys)
		return nil
	}, gUnlocked, gAuths, gHolders, gCards, gActiveCards, gCerts, gRevoked, gExpiring, gEscrowed)
}
