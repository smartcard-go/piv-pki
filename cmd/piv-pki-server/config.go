package main

import (
	"errors"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"
)

type serverConfig struct {
	configFile            string
	configUsed            string
	dbPath                string
	adminListen           string
	adminTailscale        string
	adminTailscaleState   string
	adminTailscaleAuthKey string
	adminTailscaleEphem   bool
	adminTailscaleTLS     bool
	adminTailscaleFunnel  bool
	publicAddr            string
	publicMinimal         bool
	publicSCEP            bool
	cacheRedisURL         string
	otelEndpoint          string
	otelInsecure          bool
	tlsCert               string
	tlsKey                string
	passphraseFile        string
	tpmDevice             string
	tpmPassphraseBlob     string
	adminPassword         string
	mtlsHeader            string
	mtlsAllow             string
	trustedProxies        string
	oidcIssuer            string
	oidcClientID          string
	oidcClientSecret      string
	oidcRedirectURL       string
	oidcAllowEmails       string
	oidcAllowGroups       string
	oidcAdminGroups       string
	oidcGroupsClaim       string
	oidcSelfService       bool
	oidcDisplayName       string
	corsOrigins           string
	reflect               bool
	acmeEnabled           bool
	acmeBaseURL           string
	acmeRequireEAB        bool
	acmeDomains           string
	acmeValidityDays      int
	estEnabled            bool
	estValidityDays       int
	scepEnabled           bool
	scepChallenge         string
	scepValidityDays      int
	backupDir             string
	backupInterval        time.Duration
	backupKeep            int
	backupAgeRecipients   string
	alertWebhook          string
	alertWebhookSecret    string
	alertSlackWebhook     string
	alertSlackToken       string
	alertSlackChannel     string
	alertSMTPHost         string
	alertSMTPPort         int
	alertSMTPUser         string
	alertSMTPPass         string
	alertSMTPFrom         string
	alertSMTPTo           string
	alertWindow           time.Duration
	maintainInterval      time.Duration
	logFormat             string
	temporalMode          string
	temporalAddress       string
	temporalNamespace     string
	temporalDB            string
	temporalPort          int
	temporalTLSCert       string
	temporalTLSKey        string
	temporalTLSCA         string
}

var forbiddenSecretKeys = slices.Concat(
	clikitcfg.DefaultForbiddenSecretKeys,
	[]string{
		"passphrase",
		"admin-password", "admin_password",
		"admin-tailscale-authkey", "admin_tailscale_authkey",
		"tsnet-authkey", "tsnet_authkey",
		"oidc-client-secret", "oidc_client_secret",
		"alert-webhook-secret", "alert_webhook_secret",
		"alert-slack-webhook", "alert_slack_webhook",
		"alert-slack-token", "alert_slack_token",
		"alert-smtp-password", "alert_smtp_password",
		"scep-challenge", "scep_challenge",
		"cache-redis-url", "cache_redis_url",
	},
)

func (c *serverConfig) registerFlags(cmd *cobra.Command) {
	pf := cmd.PersistentFlags()
	pf.StringVar(&c.configFile, "config", "", "YAML, TOML, or JSON config file (env PIV_PKI_SERVER_CONFIG)")
	pf.StringVar(&c.dbPath, "db", "./piv-pki.db", "SQLite database path")
	pf.StringVar(&c.adminListen, "admin-listen", "", "Local interface:port for the Admin API and web UI (default: 127.0.0.1:8443; mutually exclusive with --admin-tailscale)")
	pf.StringVar(&c.adminTailscale, "admin-tailscale", "", "Tailscale tsnet node hostname for the Admin API and web UI (mutually exclusive with --admin-listen)")
	pf.StringVar(&c.adminTailscaleState, "admin-tailscale-state-dir", "", "Directory for persistent Tailscale tsnet state (default: <db-dir>/tsnet)")
	pf.StringVar(&c.adminTailscaleAuthKey, "admin-tailscale-authkey", "", "Tailscale auth key (or set TS_AUTHKEY env var)")
	pf.BoolVar(&c.adminTailscaleEphem, "admin-tailscale-ephemeral", false, "Register the Tailscale tsnet node as ephemeral")
	pf.BoolVar(&c.adminTailscaleTLS, "admin-tailscale-tls", true, "Serve Admin API over automatic Tailscale HTTPS (:443); false uses HTTP (:80)")
	pf.BoolVar(&c.adminTailscaleFunnel, "admin-tailscale-funnel", false, "Expose Tailscale tsnet listener publicly via Tailscale Funnel (not recommended for Admin API)")
	pf.StringVar(&c.publicAddr, "public-listen", ":8080", "Plain-HTTP CRL/AIA/OCSP listen address (empty to disable)")
	pf.BoolVar(&c.publicMinimal, "public-minimal", false, "Restrict --public-listen strictly to RFC 5280 endpoints (CRL, AIA, CA certs, OCSP; disables /qr, /ssh, .mobileconfig)")
	pf.BoolVar(&c.publicSCEP, "public-scep", false, "Also expose /scep on the unencrypted --public-listen server (by default /scep is only on the Admin server)")
	pf.StringVar(&c.cacheRedisURL, "cache-redis-url", "", "Optional Redis URL (redis:// or rediss://) for distributed OCSP caching (or PIV_PKI_CACHE_REDIS_URL; empty = in-memory LRU)")
	pf.StringVar(&c.otelEndpoint, "otel-endpoint", "", "OpenTelemetry OTLP gRPC endpoint (e.g. 127.0.0.1:4317; or set OTEL_EXPORTER_OTLP_ENDPOINT)")
	pf.BoolVar(&c.otelInsecure, "otel-insecure", false, "Use plaintext gRPC for OpenTelemetry OTLP exporter")
	pf.StringVar(&c.tlsCert, "tls-cert", "", "TLS certificate PEM file for --admin-listen")
	pf.StringVar(&c.tlsKey, "tls-key", "", "TLS private key PEM file for --admin-listen")
	pf.StringVar(&c.passphraseFile, "passphrase-file", "", "File containing CA key passphrase for unattended unlock")
	pf.StringVar(&c.tpmDevice, "tpm-device", "", "TPM 2.0 device path (default: platform default, e.g. /dev/tpmrm0)")
	pf.StringVar(&c.tpmPassphraseBlob, "tpm-passphrase-blob", "", "TPM-sealed CA passphrase blob produced by 'piv-pki-server tpm seal'")
	pf.StringVar(&c.adminPassword, "admin-password", "", "Initial admin password (applied only when unconfigured)")
	pf.StringVar(&c.mtlsHeader, "mtls-header", "", "Reverse-proxy header holding client cert SHA-256 hex")
	pf.StringVar(&c.mtlsAllow, "mtls-allow", "", "Comma-separated allowed admin client cert SHA-256 fingerprints")
	pf.StringVar(&c.trustedProxies, "trusted-proxies", "", "Comma-separated CIDR ranges of reverse proxies allowed to set X-Forwarded-For / X-Forwarded-Proto")
	pf.StringVar(&c.oidcIssuer, "oidc-issuer", "", "OpenID Connect issuer URL (empty = disabled; e.g. https://auth.example.com)")
	pf.StringVar(&c.oidcClientID, "oidc-client-id", "", "OpenID Connect client ID")
	pf.StringVar(&c.oidcClientSecret, "oidc-client-secret", "", "OpenID Connect client secret (or set PIV_PKI_OIDC_CLIENT_SECRET env var)")
	pf.StringVar(&c.oidcRedirectURL, "oidc-redirect-url", "", "OpenID Connect callback URL (defaults to <scheme>://<host>/auth/oidc/callback)")
	pf.StringVar(&c.oidcAllowEmails, "oidc-allow-emails", "", "Comma-separated allowed OIDC admin emails or subject IDs")
	pf.StringVar(&c.oidcAllowGroups, "oidc-allow-groups", "", "Comma-separated allowed OIDC groups")
	pf.StringVar(&c.oidcAdminGroups, "oidc-admin-groups", "", "Comma-separated OIDC groups granted administrator role (others get cardholder role if --oidc-self-service)")
	pf.StringVar(&c.oidcGroupsClaim, "oidc-groups-claim", "groups", "OIDC ID token claim name containing user groups")
	pf.BoolVar(&c.oidcSelfService, "oidc-self-service", false, "Allow non-admin OIDC users to sign in with the cardholder self-service role")
	pf.StringVar(&c.oidcDisplayName, "oidc-display-name", "Single Sign-On (OIDC)", "Label shown on the OIDC sign-in button")
	pf.StringVar(&c.corsOrigins, "cors-origins", "", "Comma-separated allowed CORS origins (empty = same-origin only)")
	pf.BoolVar(&c.reflect, "reflect", false, "Enable gRPC server reflection (v1/v1alpha)")
	pf.BoolVar(&c.acmeEnabled, "acme", false, "Enable embedded RFC 8555 ACME server at /acme/directory")
	pf.StringVar(&c.acmeBaseURL, "acme-base-url", "", "Public ACME base URL (e.g. https://ca.home.arpa:8443/acme; defaults to admin address)")
	pf.BoolVar(&c.acmeRequireEAB, "acme-require-eab", true, "Require External Account Binding (EAB) for new ACME accounts")
	pf.StringVar(&c.acmeDomains, "acme-domains", "", "Comma-separated allowed ACME domain suffixes (e.g. home.arpa,internal; empty = any)")
	pf.IntVar(&c.acmeValidityDays, "acme-validity-days", 90, "Validity period in days for ACME-issued TLS certificates")
	pf.BoolVar(&c.estEnabled, "est", false, "Enable RFC 7030 EST server at /.well-known/est/")
	pf.IntVar(&c.estValidityDays, "est-validity-days", 90, "Validity period in days for EST-issued certificates")
	pf.BoolVar(&c.scepEnabled, "scep", false, "Enable RFC 8894 SCEP server at /scep (on Admin server; add --public-scep to expose on --public-listen)")
	pf.StringVar(&c.scepChallenge, "scep-challenge", "", "Shared challengePassword required for SCEP PKIOperation enrollment (or PIV_PKI_SCEP_CHALLENGE)")
	pf.IntVar(&c.scepValidityDays, "scep-validity-days", 90, "Validity period in days for SCEP-issued certificates")
	pf.StringVar(&c.backupDir, "backup-dir", "", "Directory for automated online SQLite backups (empty = disabled)")
	pf.DurationVar(&c.backupInterval, "backup-interval", 24*time.Hour, "Automated SQLite backup interval")
	pf.IntVar(&c.backupKeep, "backup-keep", 7, "Number of automated SQLite backups to retain")
	pf.StringVar(&c.backupAgeRecipients, "backup-age-recipients", "", "Comma-separated post-quantum age1pq1... recipients to encrypt automated SQLite backups")
	pf.StringVar(&c.alertWebhook, "alert-webhook", "", "Generic JSON webhook URL for certificate/card expiry alerts (e.g. ntfy/Discord)")
	pf.StringVar(&c.alertWebhookSecret, "alert-webhook-secret", "", "Optional HMAC-SHA256 signing secret for --alert-webhook (or PIV_PKI_ALERT_WEBHOOK_SECRET)")
	pf.StringVar(&c.alertSlackWebhook, "alert-slack-webhook", "", "Slack Incoming Webhook URL for expiry alerts (or PIV_PKI_ALERT_SLACK_WEBHOOK)")
	pf.StringVar(&c.alertSlackToken, "alert-slack-token", "", "Slack Bot OAuth token (xoxb-...) for expiry alerts (or PIV_PKI_ALERT_SLACK_TOKEN)")
	pf.StringVar(&c.alertSlackChannel, "alert-slack-channel", "", "Slack channel ID or name for --alert-slack-token alerts (e.g. #pki-alerts)")
	pf.StringVar(&c.alertSMTPHost, "alert-smtp-host", "", "SMTP server hostname for email alerts")
	pf.IntVar(&c.alertSMTPPort, "alert-smtp-port", 587, "SMTP server port")
	pf.StringVar(&c.alertSMTPUser, "alert-smtp-user", "", "SMTP authentication username")
	pf.StringVar(&c.alertSMTPPass, "alert-smtp-password", "", "SMTP authentication password (or PIV_PKI_ALERT_SMTP_PASSWORD)")
	pf.StringVar(&c.alertSMTPFrom, "alert-smtp-from", "", "Sender email address for SMTP alerts")
	pf.StringVar(&c.alertSMTPTo, "alert-smtp-to", "", "Comma-separated admin recipient emails for SMTP alerts")
	pf.DurationVar(&c.alertWindow, "alert-window", 14*24*time.Hour, "Alert when active certs or cards expire within this duration")
	pf.DurationVar(&c.maintainInterval, "maintain-interval", time.Hour, "Background CRL/OCSP maintenance interval")
	pf.StringVar(&c.logFormat, "log-format", "text", "Log format: text or json")
	pf.StringVar(&c.temporalMode, "temporal-mode", "embedded", "Temporal workflow engine mode: embedded, external, or off")
	pf.StringVar(&c.temporalAddress, "temporal-address", "", "External Temporal frontend address (e.g. 127.0.0.1:7233)")
	pf.StringVar(&c.temporalNamespace, "temporal-namespace", "default", "Temporal namespace")
	pf.StringVar(&c.temporalDB, "temporal-db", "", "SQLite DB path for embedded Temporal (default: <db>-temporal.db)")
	pf.IntVar(&c.temporalPort, "temporal-port", 0, "Frontend gRPC port for embedded Temporal (0 = random loopback port)")
	pf.StringVar(&c.temporalTLSCert, "temporal-tls-cert", "", "Client TLS cert PEM for external Temporal")
	pf.StringVar(&c.temporalTLSKey, "temporal-tls-key", "", "Client TLS key PEM for external Temporal")
	pf.StringVar(&c.temporalTLSCA, "temporal-tls-ca", "", "Root CA PEM for external Temporal")
}

func (c *serverConfig) configCmd() *cobra.Command {
	cfgCmd := &cobra.Command{Use: "config", Short: "inspect resolved server configuration"}
	cfgCmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "show resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s := sheet.New(cmd.OutOrStdout())
			s.Row("Config file", cmpOr(c.configUsed, "(none)"))
			s.Row("DB", c.dbPath)
			if c.adminTailscale != "" {
				s.Row("Admin mode", "tailscale")
				s.Row("Admin Tailscale", c.adminTailscale)
				s.Row("Tailscale state dir", c.resolvedTSNetDir())
				s.Row("Tailscale HTTPS", strconv.FormatBool(c.adminTailscaleTLS || c.adminTailscaleFunnel))
			} else {
				s.Row("Admin mode", "local")
				s.Row("Admin listen", c.adminListen)
				s.Row("TLS enabled", strconv.FormatBool(c.tlsCert != "" && c.tlsKey != ""))
			}
			s.Row("Public listen", cmpOr(c.publicAddr, "(disabled)"))
			if c.publicAddr != "" {
				s.Row("Public minimal", strconv.FormatBool(c.publicMinimal))
				s.Row("Public SCEP", strconv.FormatBool(c.publicSCEP))
			}
			s.Row("OTel OTLP endpoint", cmpOr(c.otelEndpoint, "(disabled)"))
			s.Row("TPM passphrase blob", cmpOr(c.tpmPassphraseBlob, "(disabled)"))
			s.Row("Trusted proxies", cmpOr(c.trustedProxies, "(loopback only)"))
			s.Row("OIDC issuer", cmpOr(c.oidcIssuer, "(disabled)"))
			if c.oidcIssuer != "" {
				s.Row("OIDC client ID", c.oidcClientID)
				s.Row("OIDC redirect URL", cmpOr(c.oidcRedirectURL, "(auto)"))
				s.Row("OIDC allow emails", cmpOr(c.oidcAllowEmails, "(any)"))
				s.Row("OIDC allow groups", cmpOr(c.oidcAllowGroups, "(any)"))
				s.Row("OIDC admin groups", cmpOr(c.oidcAdminGroups, "(none)"))
				s.Row("OIDC self-service", strconv.FormatBool(c.oidcSelfService))
				s.Row("OIDC display name", c.oidcDisplayName)
			}
			s.Row("CORS origins", cmpOr(c.corsOrigins, "(same-origin only)"))
			s.Row("Reflection", strconv.FormatBool(c.reflect))
			s.Row("ACME enabled", strconv.FormatBool(c.acmeEnabled))
			if c.acmeEnabled {
				s.Row("ACME base URL", c.resolvedACMEBaseURL(""))
				s.Row("ACME require EAB", strconv.FormatBool(c.acmeRequireEAB))
				s.Row("ACME domains", cmpOr(c.acmeDomains, "(any)"))
				s.Row("ACME validity days", strconv.Itoa(c.acmeValidityDays))
			}
			s.Row("EST enabled", strconv.FormatBool(c.estEnabled))
			s.Row("SCEP enabled", strconv.FormatBool(c.scepEnabled))
			s.Row("Backup dir", cmpOr(c.backupDir, "(disabled)"))
			s.Row("Alert webhook", cmpOr(c.alertWebhook, "(disabled)"))
			s.Row("Alert Slack webhook", strconv.FormatBool(c.alertSlackWebhook != ""))
			s.Row("Alert Slack bot", strconv.FormatBool(c.alertSlackToken != "" && c.alertSlackChannel != ""))
			s.Row("Alert SMTP host", cmpOr(c.alertSMTPHost, "(disabled)"))
			s.Row("Temporal mode", c.temporalMode)
			switch c.temporalMode {
			case "external":
				s.Row("Temporal address", c.temporalAddress)
			case "embedded":
				s.Row("Temporal DB", c.resolvedTemporalDB())
				s.Row("Temporal port", strconv.Itoa(c.temporalPort))
			}
			s.Row("Temporal namespace", c.temporalNamespace)
			s.Row("Maintain interval", c.maintainInterval.String())
			s.Row("Log format", c.logFormat)
			return s.Flush()
		},
	})
	return cfgCmd
}

func (c *serverConfig) load(cmd *cobra.Command) error {
	file := c.configFile
	if file == "" && !cmd.Flags().Changed("config") {
		file = os.Getenv("PIV_PKI_SERVER_CONFIG")
	}
	v, used, err := clikitcfg.Load(cmd, clikitcfg.Options{
		AppName:    "piv-pki-server",
		EnvPrefix:  "PIV_PKI",
		ConfigFile: file,
		Defaults: map[string]any{
			"db":                  "./piv-pki.db",
			"public-listen":       ":8080",
			"oidc-groups-claim":   "groups",
			"oidc-display-name":   "Single Sign-On (OIDC)",
			"acme-require-eab":    true,
			"acme-validity-days":  90,
			"est-validity-days":   90,
			"backup-interval":     24 * time.Hour,
			"backup-keep":         7,
			"alert-window":        14 * 24 * time.Hour,
			"admin-tailscale-tls": true,
			"maintain-interval":   time.Hour,
			"log-format":          "text",
			"temporal-mode":       "embedded",
			"temporal-namespace":  "default",
		},
		ForbiddenKeys: forbiddenSecretKeys,
	})
	if err != nil {
		return err
	}
	c.configUsed = used
	c.dbPath = v.GetString("db")
	c.adminListen = strings.TrimSpace(v.GetString("admin-listen"))
	c.adminTailscale = strings.TrimSpace(v.GetString("admin-tailscale"))
	if c.adminListen != "" && c.adminTailscale != "" {
		return errors.New("cannot set both --admin-listen and --admin-tailscale: run the admin server either on a local interface OR on Tailscale")
	}
	if c.adminListen == "" && c.adminTailscale == "" {
		c.adminListen = "127.0.0.1:8443"
	}
	c.adminTailscaleState = v.GetString("admin-tailscale-state-dir")
	c.adminTailscaleEphem = v.GetBool("admin-tailscale-ephemeral")
	c.adminTailscaleTLS = v.GetBool("admin-tailscale-tls")
	c.adminTailscaleFunnel = v.GetBool("admin-tailscale-funnel")
	c.publicAddr = v.GetString("public-listen")
	c.publicMinimal = v.GetBool("public-minimal")
	c.publicSCEP = v.GetBool("public-scep")
	if c.cacheRedisURL == "" {
		c.cacheRedisURL = os.Getenv("PIV_PKI_CACHE_REDIS_URL")
	}
	c.otelEndpoint = v.GetString("otel-endpoint")
	c.otelInsecure = v.GetBool("otel-insecure")
	c.tlsCert = v.GetString("tls-cert")
	c.tlsKey = v.GetString("tls-key")
	c.passphraseFile = v.GetString("passphrase-file")
	c.tpmDevice = v.GetString("tpm-device")
	c.tpmPassphraseBlob = v.GetString("tpm-passphrase-blob")
	if c.adminPassword == "" {
		c.adminPassword = os.Getenv("PIV_PKI_ADMIN_PASSWORD")
	}
	c.mtlsHeader = v.GetString("mtls-header")
	c.mtlsAllow = v.GetString("mtls-allow")
	c.trustedProxies = v.GetString("trusted-proxies")
	c.oidcIssuer = v.GetString("oidc-issuer")
	c.oidcClientID = v.GetString("oidc-client-id")
	if c.oidcClientSecret == "" {
		c.oidcClientSecret = os.Getenv("PIV_PKI_OIDC_CLIENT_SECRET")
	}
	c.oidcRedirectURL = v.GetString("oidc-redirect-url")
	c.oidcAllowEmails = v.GetString("oidc-allow-emails")
	c.oidcAllowGroups = v.GetString("oidc-allow-groups")
	c.oidcAdminGroups = v.GetString("oidc-admin-groups")
	c.oidcGroupsClaim = v.GetString("oidc-groups-claim")
	c.oidcSelfService = v.GetBool("oidc-self-service")
	c.oidcDisplayName = v.GetString("oidc-display-name")
	c.corsOrigins = v.GetString("cors-origins")
	c.reflect = v.GetBool("reflect")
	c.acmeEnabled = v.GetBool("acme")
	c.acmeBaseURL = v.GetString("acme-base-url")
	c.acmeRequireEAB = v.GetBool("acme-require-eab")
	c.acmeDomains = v.GetString("acme-domains")
	c.acmeValidityDays = v.GetInt("acme-validity-days")
	c.estEnabled = v.GetBool("est")
	c.estValidityDays = v.GetInt("est-validity-days")
	c.scepEnabled = v.GetBool("scep")
	if c.scepChallenge == "" {
		c.scepChallenge = os.Getenv("PIV_PKI_SCEP_CHALLENGE")
	}
	c.scepValidityDays = v.GetInt("scep-validity-days")
	c.backupDir = v.GetString("backup-dir")
	c.backupInterval = v.GetDuration("backup-interval")
	c.backupKeep = v.GetInt("backup-keep")
	c.backupAgeRecipients = v.GetString("backup-age-recipients")
	c.alertWebhook = v.GetString("alert-webhook")
	if c.alertWebhookSecret == "" {
		c.alertWebhookSecret = os.Getenv("PIV_PKI_ALERT_WEBHOOK_SECRET")
	}
	if c.alertSlackWebhook == "" {
		c.alertSlackWebhook = os.Getenv("PIV_PKI_ALERT_SLACK_WEBHOOK")
	}
	if c.alertSlackToken == "" {
		c.alertSlackToken = os.Getenv("PIV_PKI_ALERT_SLACK_TOKEN")
	}
	c.alertSlackChannel = v.GetString("alert-slack-channel")
	c.alertSMTPHost = v.GetString("alert-smtp-host")
	c.alertSMTPPort = v.GetInt("alert-smtp-port")
	c.alertSMTPUser = v.GetString("alert-smtp-user")
	if c.alertSMTPPass == "" {
		c.alertSMTPPass = os.Getenv("PIV_PKI_ALERT_SMTP_PASSWORD")
	}
	c.alertSMTPFrom = v.GetString("alert-smtp-from")
	c.alertSMTPTo = v.GetString("alert-smtp-to")
	c.alertWindow = v.GetDuration("alert-window")
	c.maintainInterval = v.GetDuration("maintain-interval")
	c.logFormat = v.GetString("log-format")
	c.temporalMode = v.GetString("temporal-mode")
	c.temporalAddress = v.GetString("temporal-address")
	c.temporalNamespace = v.GetString("temporal-namespace")
	c.temporalDB = v.GetString("temporal-db")
	c.temporalPort = v.GetInt("temporal-port")
	c.temporalTLSCert = v.GetString("temporal-tls-cert")
	c.temporalTLSKey = v.GetString("temporal-tls-key")
	c.temporalTLSCA = v.GetString("temporal-tls-ca")
	return nil
}

func (c *serverConfig) resolvedTemporalDB() string {
	if c.temporalDB != "" {
		return c.temporalDB
	}
	if c.dbPath == ":memory:" {
		return ":memory:"
	}
	return strings.TrimSuffix(c.dbPath, ".db") + "-temporal.db"
}

func (c *serverConfig) resolvedACMEBaseURL(tsFQDN string) string {
	if strings.TrimSpace(c.acmeBaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(c.acmeBaseURL), "/")
	}
	if tsFQDN != "" {
		scheme := "https"
		if !c.adminTailscaleTLS && !c.adminTailscaleFunnel {
			scheme = "http"
		}
		return scheme + "://" + tsFQDN + "/acme"
	}
	scheme := "http"
	if c.tlsCert != "" && c.tlsKey != "" {
		scheme = "https"
	}
	return scheme + "://" + c.adminListen + "/acme"
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
