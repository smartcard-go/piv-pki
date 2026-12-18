package workflow

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"go.temporal.io/server/common/cluster"
	"go.temporal.io/server/common/config"
	"go.temporal.io/server/common/dynamicconfig"
	tlog "go.temporal.io/server/common/log"
	"go.temporal.io/server/common/persistence/sql/sqlplugin"
	_ "go.temporal.io/server/common/persistence/sql/sqlplugin/sqlite" // register pure-Go SQLite plugin
	sqliteschema "go.temporal.io/server/schema/sqlite"
	tserver "go.temporal.io/server/temporal"
)

// EmbeddedConfig configures the embedded in-process Temporal server.
type EmbeddedConfig struct {
	DBPath       string // SQLite file path, or ":memory:"
	Namespace    string // default "default"
	FrontendPort int    // 0 = allocate an ephemeral loopback port
}

// EmbeddedServer wraps a running in-process Temporal server.
type EmbeddedServer struct {
	server  tserver.Server
	Address string
}

// Stop shuts down the embedded Temporal server.
func (e *EmbeddedServer) Stop() error {
	if e == nil || e.server == nil {
		return nil
	}
	return e.server.Stop()
}

// StartEmbedded initializes SQLite (if needed) and starts an in-process
// Temporal server bound strictly to 127.0.0.1.
func StartEmbedded(ctx context.Context, cfg EmbeddedConfig) (*EmbeddedServer, error) {
	ns := cfg.Namespace
	if ns == "" {
		ns = "default"
	}

	fePort := cfg.FrontendPort
	if fePort <= 0 {
		var err error
		fePort, err = freePort(ctx)
		if err != nil {
			return nil, fmt.Errorf("temporal: allocate frontend port: %w", err)
		}
	}
	ports, err := freePorts(ctx, 7)
	if err != nil {
		return nil, fmt.Errorf("temporal: allocate internal ports: %w", err)
	}

	sqlCfg := buildSQLiteConfig(cfg.DBPath)

	const clusterName = "active"
	if cfg.DBPath != "" && cfg.DBPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(cfg.DBPath), 0o700); err != nil {
			return nil, fmt.Errorf("temporal: mkdir: %w", err)
		}
		nsCfg, err := sqliteschema.NewNamespaceConfig(clusterName, ns, false, nil)
		if err != nil {
			return nil, fmt.Errorf("temporal: namespace config: %w", err)
		}
		if err := sqliteschema.CreateNamespaces(&sqlCfg, nsCfg); err != nil {
			return nil, fmt.Errorf("temporal: create namespace %q: %w", ns, err)
		}
		_ = os.Chmod(cfg.DBPath, 0o600)
	}

	addr := fmt.Sprintf("127.0.0.1:%d", fePort)
	tcfg := &config.Config{
		Persistence: config.Persistence{
			DefaultStore:     "sqlite-default",
			VisibilityStore:  "sqlite-visibility",
			NumHistoryShards: 1,
			DataStores: map[string]config.DataStore{
				"sqlite-default":    {SQL: &sqlCfg},
				"sqlite-visibility": {SQL: &sqlCfg},
			},
			TransactionSizeLimit: dynamicconfig.GetIntPropertyFn(14 * 1024 * 1024),
		},
		Global: config.Global{
			Membership: config.Membership{
				MaxJoinDuration:  30 * time.Second,
				BroadcastAddress: "127.0.0.1",
			},
		},
		Services: map[string]config.Service{
			"frontend": {RPC: config.RPC{GRPCPort: fePort, MembershipPort: ports[0], BindOnIP: "127.0.0.1"}},
			"history":  {RPC: config.RPC{GRPCPort: ports[1], MembershipPort: ports[2], BindOnIP: "127.0.0.1"}},
			"matching": {RPC: config.RPC{GRPCPort: ports[3], MembershipPort: ports[4], BindOnIP: "127.0.0.1"}},
			"worker":   {RPC: config.RPC{GRPCPort: ports[5], MembershipPort: ports[6], BindOnIP: "127.0.0.1"}},
		},
		ClusterMetadata: &cluster.Config{
			EnableGlobalNamespace:    false,
			FailoverVersionIncrement: 10,
			MasterClusterName:        clusterName,
			CurrentClusterName:       clusterName,
			ClusterInformation: map[string]cluster.ClusterInformation{
				clusterName: {
					Enabled:                true,
					InitialFailoverVersion: 1,
					RPCAddress:             addr,
				},
			},
		},
		DCRedirectionPolicy: config.DCRedirectionPolicy{
			Policy: "noop",
		},
	}

	srv, err := tserver.NewServer(
		tserver.ForServices(tserver.DefaultServices),
		tserver.WithConfig(tcfg),
		tserver.WithDynamicConfigClient(dynamicconfig.NewNoopClient()),
		tserver.WithLogger(tlog.NewNoopLogger()),
	)
	if err != nil {
		return nil, fmt.Errorf("temporal: new server: %w", err)
	}
	if err := srv.Start(); err != nil {
		return nil, fmt.Errorf("temporal: start server: %w", err)
	}
	return &EmbeddedServer{server: srv, Address: addr}, nil
}

func buildSQLiteConfig(dbPath string) config.SQL {
	if dbPath == "" || dbPath == ":memory:" {
		return config.SQL{
			PluginName:      sqlplugin.PluginNameSQLite,
			DatabaseName:    "pivpki_temporal",
			ConnectAddr:     "localhost",
			ConnectProtocol: "tcp",
			ConnectAttributes: map[string]string{
				"mode":  "memory",
				"cache": "private",
			},
			MaxConns:        1,
			MaxIdleConns:    1,
			MaxConnLifetime: time.Hour,
		}
	}
	return config.SQL{
		PluginName:      sqlplugin.PluginNameSQLite,
		DatabaseName:    dbPath,
		ConnectAddr:     "localhost",
		ConnectProtocol: "tcp",
		ConnectAttributes: map[string]string{
			"journal_mode": "wal",
			"synchronous":  "normal",
			"busy_timeout": "5000",
			"setup":        "true",
		},
		MaxConns:        1,
		MaxIdleConns:    1,
		MaxConnLifetime: time.Hour,
	}
}

func freePort(ctx context.Context) (int, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = ln.Close() }()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, fmt.Errorf("unexpected listener addr %T", ln.Addr())
	}
	return addr.Port, nil
}

func freePorts(ctx context.Context, n int) ([]int, error) {
	var lc net.ListenConfig
	out := make([]int, 0, n)
	lns := make([]net.Listener, 0, n)
	defer func() {
		for _, l := range lns {
			_ = l.Close()
		}
	}()
	for range n {
		ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		lns = append(lns, ln)
		addr, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			return nil, fmt.Errorf("unexpected listener addr %T", ln.Addr())
		}
		out = append(out, addr.Port)
	}
	return out, nil
}
