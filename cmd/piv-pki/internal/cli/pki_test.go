package cli

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
)

// TestMain keeps the keys' encryption cheap: a test's keys need no
// protection.
func TestMain(m *testing.M) {
	pkcs8.Iterations = 1000
	os.Exit(m.Run())
}

// pivPKI runs the command with args, and is what it wrote and its exit code.
func pivPKI(t *testing.T, args ...string) (string, int) {
	t.Helper()
	var out bytes.Buffer
	code := Execute(t.Context(), args, &out, &out)
	return out.String(), code
}

func unsetEnv(t *testing.T, key string) {
	t.Helper()
	t.Setenv(key, "")
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
}

func isolateConfig(t *testing.T) {
	t.Helper()
	empty := t.TempDir()
	t.Setenv("HOME", empty)
	t.Setenv("XDG_CONFIG_HOME", empty)
	for _, k := range []string{
		"PIV_PKI_CONFIG", "PIV_PKI_DIR", "PIV_PKI_READER",
		"PIV_PKI_LISTEN", "PIV_PKI_TRACE",
		"PIV_READER",
	} {
		unsetEnv(t, k)
	}
}

func newTestPKI(t *testing.T) string {
	t.Helper()
	isolateConfig(t)
	dir := t.TempDir()
	t.Setenv("PIV_PKI_PASSPHRASE", "secret")
	out, code := pivPKI(t, "--dir", dir, "init", "--organization", "Example Org", "--country", "SE",
		"--base-url", "http://pki.example.com/piv", "--agency-code", "1234", "--system-code", "5678",
		"--policy-arc", "1.3.6.1.4.1.99999.1")
	if code != 0 {
		t.Fatalf("init exits %d: %s", code, out)
	}
	if !strings.Contains(out, "Made a piv PKI") || !strings.Contains(out, "1.3.6.1.4.1.99999.1.1") {
		t.Errorf("init says %q", out)
	}
	return dir
}

func TestInitListRevoke(t *testing.T) {
	dir := newTestPKI(t)
	names := pki.DefaultNames(time.Now())

	out, code := pivPKI(t, "--dir", dir, "ca", "list")
	if code != 0 || !strings.Contains(out, names.Root) || !strings.Contains(out, names.IssuingCA) || !strings.Contains(out, names.ContentSigning) {
		t.Errorf("ca list exits %d: %s", code, out)
	}

	out, code = pivPKI(t, "--dir", dir, "list")
	if code != 0 {
		t.Fatalf("list exits %d: %s", code, out)
	}
	var (
		rows   int
		signer string
	)
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] == "SERIAL" || strings.HasPrefix(fields[0], "-") {
			continue
		}
		rows++
		if fields[1] == pki.RoleContentSigning.String() {
			signer = fields[0]
		}
	}
	if rows != 4 || signer == "" { // the root, the issuing CA, content signing and OCSP
		t.Fatalf("list (%d rows, signer=%q):\n%s", rows, signer, out)
	}

	out, code = pivPKI(t, "--dir", dir, "revoke", "--serial", signer, "--reason", "superseded")
	if code != 0 || !strings.Contains(out, "Revoked "+signer) || !strings.Contains(out, "Signed the CRL of "+names.IssuingCA) {
		t.Errorf("revoke exits %d: %s", code, out)
	}
	out, _ = pivPKI(t, "--dir", dir, "list")
	if !strings.Contains(out, "revoked: superseded") {
		t.Errorf("list after revoking: %s", out)
	}

	out, code = pivPKI(t, "--dir", dir, "crl", "--days", "7")
	if code != 0 || strings.Count(out, "Signed the CRL of") != 2 {
		t.Errorf("crl exits %d: %s", code, out)
	}
}

func TestRefusals(t *testing.T) {
	dir := newTestPKI(t)
	for name, args := range map[string][]string{
		"https base URL": {"--dir", t.TempDir(), "init", "--organization", "O", "--agency-code", "1234", "--system-code", "5678", "--base-url", "https://pki.example.com"},
		"no PIV codes":   {"--dir", t.TempDir(), "init", "--organization", "O"},
		"PIV-I codes":    {"--dir", t.TempDir(), "init", "--organization", "O", "--profile", "piv-i", "--agency-code", "1234"},
		"init twice":     {"--dir", dir, "init", "--organization", "O", "--agency-code", "1234", "--system-code", "5678"},
		"revoke what":    {"--dir", dir, "revoke"},
		"unknown reason": {"--dir", dir, "revoke", "--serial", "1", "--reason", "boredom"},
	} {
		if out, code := pivPKI(t, args...); code == 0 {
			t.Errorf("%s: taken: %s", name, out)
		}
	}
}

func TestNoPassphrase(t *testing.T) {
	dir := newTestPKI(t)
	if err := os.Unsetenv("PIV_PKI_PASSPHRASE"); err != nil {
		t.Fatal(err)
	}
	out, code := pivPKI(t, "--dir", dir, "crl")
	if code == 0 || !strings.Contains(out, "PIV_PKI_PASSPHRASE") {
		t.Errorf("crl with no passphrase exits %d: %s", code, out)
	}
}
