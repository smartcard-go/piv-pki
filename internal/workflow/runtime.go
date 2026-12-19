package workflow

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/worker"

	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/tlsconfig"
)

// Config controls how piv-pki-server connects to Temporal.
type Config struct {
	Mode             string        // "embedded", "external", or "off"
	Address          string        // external frontend address (e.g. "127.0.0.1:7233")
	Namespace        string        // default "default"
	DBPath           string        // SQLite DB path for embedded mode
	FrontendPort     int           // optional gRPC port for embedded mode (0 = ephemeral)
	TLSCert          string        // optional client TLS cert for external mode
	TLSKey           string        // optional client TLS key for external mode
	TLSCA            string        // optional root CA cert for external mode
	MaintainInterval time.Duration // periodic maintenance schedule interval
	DB               *sql.DB       // SQLite handle for online BackupWorkflow
	BackupDir        string        // optional directory for automated SQLite backups
	BackupInterval   time.Duration // default 24h
	BackupKeep       int           // default 7
	AlertWebhook     string        // optional webhook URL for expiry notifications
	AlertWindow      time.Duration // default 14d
}

// Runtime owns the optional embedded Temporal server, SDK client, and worker.
type Runtime struct {
	embedded *EmbeddedServer
	client   client.Client
	worker   worker.Worker
	address  string
}

// Address returns the Temporal frontend gRPC address in use.
func (r *Runtime) Address() string { return r.address }

// Client returns the underlying Temporal SDK client.
func (r *Runtime) Client() client.Client { return r.client }

// Start launches Temporal (embedded or external), registers workflows and
// activities, starts the worker, and ensures the maintenance schedule exists.
func Start(ctx context.Context, cfg *Config, engine *ca.Engine, log *slog.Logger) (*Runtime, error) {
	if log == nil {
		log = slog.Default()
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = "embedded"
	}
	ns := strings.TrimSpace(cfg.Namespace)
	if ns == "" {
		ns = "default"
	}
	interval := cfg.MaintainInterval
	if interval <= 0 {
		interval = time.Hour
	}

	rt := &Runtime{}
	var tlsCfg *tls.Config

	switch mode {
	case "embedded":
		emb, err := StartEmbedded(ctx, EmbeddedConfig{
			DBPath:       cfg.DBPath,
			Namespace:    ns,
			FrontendPort: cfg.FrontendPort,
		})
		if err != nil {
			return nil, err
		}
		rt.embedded = emb
		rt.address = emb.Address
		log.InfoContext(ctx, "started embedded Temporal server", "addr", emb.Address, "namespace", ns, "db", cfg.DBPath)
	case "external":
		addr := strings.TrimSpace(cfg.Address)
		if addr == "" {
			return nil, errors.New("temporal: --temporal-address is required when --temporal-mode=external")
		}
		rt.address = addr
		if cfg.TLSCert != "" || cfg.TLSKey != "" || cfg.TLSCA != "" {
			var err error
			tlsCfg, err = loadClientTLS(cfg.TLSCert, cfg.TLSKey, cfg.TLSCA)
			if err != nil {
				return nil, err
			}
		}
		log.InfoContext(ctx, "connecting to external Temporal server", "addr", addr, "namespace", ns, "tls", tlsCfg != nil)
	default:
		return nil, fmt.Errorf("temporal: unknown mode %q (want embedded, external, or off)", cfg.Mode)
	}

	c, err := dialWithRetry(ctx, rt.address, ns, tlsCfg)
	if err != nil {
		rt.Stop()
		return nil, err
	}
	rt.client = c

	w := worker.New(c, TaskQueue, worker.Options{})
	w.RegisterWorkflow(MaintainWorkflow)
	w.RegisterWorkflow(RegenerateCRLsWorkflow)
	w.RegisterWorkflow(RotateOCSPWorkflow)
	w.RegisterWorkflow(BackupWorkflow)
	w.RegisterWorkflow(AlertExpiringWorkflow)
	w.RegisterActivity(&Activities{
		Engine:       engine,
		DB:           cfg.DB,
		BackupDir:    cfg.BackupDir,
		BackupKeep:   cfg.BackupKeep,
		AlertWebhook: cfg.AlertWebhook,
		AlertWindow:  cfg.AlertWindow,
	})

	if err := w.Start(); err != nil {
		rt.Stop()
		return nil, fmt.Errorf("temporal: start worker: %w", err)
	}
	rt.worker = w

	if err := ensureSchedule(ctx, c, MaintainScheduleID, "piv-pki-maintain-run", MaintainWorkflow, interval); err != nil {
		log.WarnContext(ctx, "failed to ensure Temporal maintenance schedule", "err", err)
	}
	if cfg.BackupDir != "" && cfg.DB != nil {
		bInt := cfg.BackupInterval
		if bInt <= 0 {
			bInt = 24 * time.Hour
		}
		if err := ensureSchedule(ctx, c, BackupScheduleID, "piv-pki-backup-run", BackupWorkflow, bInt); err != nil {
			log.WarnContext(ctx, "failed to ensure Temporal backup schedule", "err", err)
		}
	}
	if cfg.AlertWebhook != "" {
		if err := ensureSchedule(ctx, c, AlertScheduleID, "piv-pki-alert-run", AlertExpiringWorkflow, 12*time.Hour); err != nil {
			log.WarnContext(ctx, "failed to ensure Temporal alert schedule", "err", err)
		}
	}
	return rt, nil
}

// Stop gracefully stops the worker, client, and optional embedded server.
func (r *Runtime) Stop() {
	if r == nil {
		return
	}
	if r.worker != nil {
		r.worker.Stop()
	}
	if r.client != nil {
		r.client.Close()
	}
	if r.embedded != nil {
		_ = r.embedded.Stop()
	}
}

func dialWithRetry(ctx context.Context, addr, ns string, tlsCfg *tls.Config) (client.Client, error) {
	opts := client.Options{
		HostPort:  addr,
		Namespace: ns,
		ConnectionOptions: client.ConnectionOptions{
			TLS: tlsCfg,
		},
	}
	deadline := time.Now().Add(20 * time.Second)
	var lastErr error
	for {
		c, err := client.Dial(opts)
		if err == nil {
			return c, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("temporal: dial %s: %w", addr, lastErr)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func ensureSchedule(ctx context.Context, c client.Client, scheduleID, workflowID string, wf any, interval time.Duration) error {
	sc := c.ScheduleClient()
	_, err := sc.Create(ctx, client.ScheduleOptions{
		ID: scheduleID,
		Spec: client.ScheduleSpec{
			Intervals: []client.ScheduleIntervalSpec{{Every: interval}},
		},
		Action: &client.ScheduleWorkflowAction{
			ID:        workflowID,
			Workflow:  wf,
			TaskQueue: TaskQueue,
		},
	})
	if err != nil && !errors.Is(err, temporal.ErrScheduleAlreadyRunning) {
		if _, ok := errors.AsType[*serviceerror.AlreadyExists](err); !ok {
			return err
		}
	}
	return nil
}

func loadClientTLS(certPath, keyPath, caPath string) (*tls.Config, error) {
	cfg := tlsconfig.Client(false)
	if certPath != "" || keyPath != "" {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("temporal: load client TLS keypair: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	if caPath != "" {
		b, err := os.ReadFile(caPath) //nolint:gosec // operator-configured CA certificate path
		if err != nil {
			return nil, fmt.Errorf("temporal: read TLS CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, errors.New("temporal: invalid TLS CA PEM")
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}
