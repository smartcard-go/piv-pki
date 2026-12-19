// Package telemetry configures OpenTelemetry tracing and metrics (OTLP gRPC
// and optional Prometheus /metrics scrape endpoint) and exposes PKI domain
// instrumentation for piv-pki-server.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	promclient "github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.34.0"
)

// Config controls OpenTelemetry trace and metric exporters.
type Config struct {
	ServiceName    string
	ServiceVersion string
	OTLPEndpoint   string // e.g. "127.0.0.1:4317" (falls back to OTEL_EXPORTER_OTLP_ENDPOINT)
	OTLPInsecure   bool   // use plaintext gRPC for OTLP
	Prometheus     bool   // enable Prometheus /metrics exporter
}

// Provider holds initialized OTel trace and metric providers.
type Provider struct {
	tp      *sdktrace.TracerProvider
	mp      *sdkmetric.MeterProvider
	promReg *promclient.Registry
}

// Init initializes global OpenTelemetry tracing, metrics, and context propagation.
func Init(ctx context.Context, cfg Config) (*Provider, error) {
	name := strings.TrimSpace(cfg.ServiceName)
	if name == "" {
		name = "piv-pki-server"
	}
	ver := strings.TrimSpace(cfg.ServiceVersion)
	if ver == "" {
		ver = "dev"
	}
	endpoint := strings.TrimSpace(cfg.OTLPEndpoint)
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(
			semconv.ServiceName(name),
			semconv.ServiceVersion(ver),
		),
		resource.WithHost(),
		resource.WithProcess(),
		resource.WithTelemetrySDK(),
	)
	if err != nil {
		return nil, fmt.Errorf("build otel resource: %w", err)
	}

	var traceOpts []sdktrace.TracerProviderOption
	traceOpts = append(traceOpts, sdktrace.WithResource(res))
	if endpoint != "" {
		opts := []otlptracegrpc.Option{otlptracegrpc.WithEndpoint(stripScheme(endpoint))}
		if cfg.OTLPInsecure || strings.HasPrefix(endpoint, "http://") {
			opts = append(opts, otlptracegrpc.WithInsecure())
		}
		exp, err := otlptracegrpc.New(ctx, opts...)
		if err != nil {
			return nil, fmt.Errorf("init otlp trace exporter: %w", err)
		}
		traceOpts = append(traceOpts, sdktrace.WithBatcher(exp))
	}
	tp := sdktrace.NewTracerProvider(traceOpts...)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	var metricOpts []sdkmetric.Option
	metricOpts = append(metricOpts, sdkmetric.WithResource(res))

	var promReg *promclient.Registry
	if cfg.Prometheus {
		promReg = promclient.NewRegistry()
		promExp, err := otelprom.New(
			otelprom.WithRegisterer(promReg),
			otelprom.WithoutScopeInfo(),
		)
		if err != nil {
			_ = tp.Shutdown(ctx)
			return nil, fmt.Errorf("init prometheus metric exporter: %w", err)
		}
		metricOpts = append(metricOpts, sdkmetric.WithReader(promExp))
	}
	if endpoint != "" {
		opts := []otlpmetricgrpc.Option{otlpmetricgrpc.WithEndpoint(stripScheme(endpoint))}
		if cfg.OTLPInsecure || strings.HasPrefix(endpoint, "http://") {
			opts = append(opts, otlpmetricgrpc.WithInsecure())
		}
		mExp, err := otlpmetricgrpc.New(ctx, opts...)
		if err != nil {
			_ = tp.Shutdown(ctx)
			return nil, fmt.Errorf("init otlp metric exporter: %w", err)
		}
		metricOpts = append(metricOpts, sdkmetric.WithReader(
			sdkmetric.NewPeriodicReader(mExp, sdkmetric.WithInterval(30*time.Second)),
		))
	}

	mp := sdkmetric.NewMeterProvider(metricOpts...)
	otel.SetMeterProvider(mp)
	initInstruments(mp)

	return &Provider{tp: tp, mp: mp, promReg: promReg}, nil
}

// MetricsHandler returns an HTTP handler serving Prometheus metrics when
// Prometheus export is enabled, or nil otherwise.
func (p *Provider) MetricsHandler() http.Handler {
	if p == nil || p.promReg == nil {
		return nil
	}
	return promhttp.HandlerFor(p.promReg, promhttp.HandlerOpts{EnableOpenMetrics: true})
}

// Shutdown flushes and shuts down the trace and metric providers.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}
	var errs []error
	if p.mp != nil {
		if err := p.mp.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if p.tp != nil {
		if err := p.tp.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func stripScheme(endpoint string) string {
	endpoint = strings.TrimPrefix(endpoint, "https://")
	endpoint = strings.TrimPrefix(endpoint, "http://")
	return strings.TrimRight(endpoint, "/")
}
