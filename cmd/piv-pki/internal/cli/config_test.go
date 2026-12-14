package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/smartcard-go/clikit/clierr"
)

func parseSheetRows(out string) map[string]string {
	rows := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if idx := strings.Index(line, "  "); idx > 0 {
			rows[strings.TrimSpace(line[:idx])] = strings.TrimSpace(line[idx:])
		}
	}
	return rows
}

func TestViperConfigPrecedence(t *testing.T) {
	isolateConfig(t)

	// 1. Defaults when no config file, env, or flags are set.
	var out bytes.Buffer
	if code := Execute(t.Context(), []string{"config", "show"}, &out, &out); code != 0 {
		t.Fatalf("config show (defaults) exits %d: %s", code, out.String())
	}
	rows := parseSheetRows(out.String())
	if rows["Config file"] != "(none)" || rows["Dir"] != "." || rows["Listen"] != ":8080" || rows["Reader"] != "" || rows["Trace"] != "false" {
		t.Errorf("unexpected defaults: %+v\nraw:\n%s", rows, out.String())
	}

	// 2. XDG config file overrides defaults.
	cfgDir := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "piv-pki")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	yamlBody := strings.Join([]string{
		"dir: /cfg/pki",
		"reader: Config Reader",
		"listen: 127.0.0.1:9000",
		"trace: true",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	if code := Execute(t.Context(), []string{"config", "show"}, &out, &out); code != 0 {
		t.Fatalf("config show (config file) exits %d: %s", code, out.String())
	}
	rows = parseSheetRows(out.String())
	if rows["Config file"] != cfgPath || rows["Dir"] != "/cfg/pki" || rows["Reader"] != "Config Reader" ||
		rows["Listen"] != "127.0.0.1:9000" || rows["Trace"] != "true" {
		t.Errorf("unexpected config-file values: %+v\nraw:\n%s", rows, out.String())
	}

	// 3. Environment variables override config file.
	t.Setenv("PIV_PKI_DIR", "/env/pki")
	t.Setenv("PIV_PKI_READER", "Env Reader")
	t.Setenv("PIV_PKI_LISTEN", "127.0.0.1:9001")
	t.Setenv("PIV_PKI_TRACE", "false")
	out.Reset()
	if code := Execute(t.Context(), []string{"config", "show"}, &out, &out); code != 0 {
		t.Fatalf("config show (env) exits %d: %s", code, out.String())
	}
	rows = parseSheetRows(out.String())
	if rows["Dir"] != "/env/pki" || rows["Reader"] != "Env Reader" || rows["Listen"] != "127.0.0.1:9001" || rows["Trace"] != "false" {
		t.Errorf("unexpected env-overridden values: %+v\nraw:\n%s", rows, out.String())
	}

	// 4. Explicit CLI flags override env and config file.
	out.Reset()
	args := []string{
		"-C", "/flag/pki",
		"-r", "Flag Reader",
		"--trace",
		"config", "show",
	}
	if code := Execute(t.Context(), args, &out, &out); code != 0 {
		t.Fatalf("config show (flags) exits %d: %s", code, out.String())
	}
	rows = parseSheetRows(out.String())
	if rows["Config file"] != cfgPath || rows["Dir"] != "/flag/pki" || rows["Reader"] != "Flag Reader" ||
		rows["Listen"] != "127.0.0.1:9001" || rows["Trace"] != "true" {
		t.Errorf("unexpected flag-overridden values: %+v\nraw:\n%s", rows, out.String())
	}
}

func TestConfigPIVReaderFallback(t *testing.T) {
	isolateConfig(t)

	// PIV_READER is used when flag, PIV_PKI_READER, and config file do not set reader.
	t.Setenv("PIV_READER", "Fallback Reader")
	out, code := pivPKI(t, "config", "show")
	if code != 0 {
		t.Fatalf("config show exits %d: %s", code, out)
	}
	if got := parseSheetRows(out)["Reader"]; got != "Fallback Reader" {
		t.Errorf("Reader = %q, want Fallback Reader", got)
	}

	// Config file reader wins over PIV_READER fallback.
	cfgPath := filepath.Join(t.TempDir(), "custom.yaml")
	if err := os.WriteFile(cfgPath, []byte("reader: File Reader\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, code = pivPKI(t, "--config", cfgPath, "config", "show")
	if code != 0 {
		t.Fatalf("config show (--config) exits %d: %s", code, out)
	}
	if got := parseSheetRows(out)["Reader"]; got != "File Reader" {
		t.Errorf("Reader = %q, want File Reader", got)
	}

	// PIV_PKI_READER wins over config file and PIV_READER.
	t.Setenv("PIV_PKI_READER", "Primary Env Reader")
	out, code = pivPKI(t, "--config", cfgPath, "config", "show")
	if code != 0 {
		t.Fatalf("config show (PIV_PKI_READER) exits %d: %s", code, out)
	}
	if got := parseSheetRows(out)["Reader"]; got != "Primary Env Reader" {
		t.Errorf("Reader = %q, want Primary Env Reader", got)
	}
}

func TestConfigRejectsSecretKeys(t *testing.T) {
	isolateConfig(t)

	secretKeys := []string{
		"passphrase",
		"piv_pki_passphrase",
		"piv-pki-passphrase",
		"pin",
		"puk",
		"admin_key",
		"admin-key",
		"management_key",
		"piv_pin",
		"piv_admin_key",
		"private_key",
	}
	for _, key := range secretKeys {
		t.Run(key, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "secret.yaml")
			if err := os.WriteFile(cfgPath, []byte(key+": hunter2\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, code := pivPKI(t, "--config", cfgPath, "config", "show")
			if code != clierr.ExitUsage {
				t.Errorf("secret key %q: exit code = %d, want %d (ExitUsage); out:\n%s", key, code, clierr.ExitUsage, out)
			}
			if !strings.Contains(out, key) {
				t.Errorf("secret key %q: error output should mention key:\n%s", key, out)
			}
		})
	}
}
