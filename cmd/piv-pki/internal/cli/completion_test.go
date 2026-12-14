package cli

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv/pivtest"

	pki "github.com/smartcard-go/piv-pki"
)

func runComplete(t *testing.T, args ...string) (stdout, stderr string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	full := append([]string{"__complete"}, args...)
	if code := Execute(t.Context(), full, &outBuf, &errBuf); code != 0 {
		t.Fatalf("__complete %v exited %d\nstdout:\n%s\nstderr:\n%s", args, code, outBuf.String(), errBuf.String())
	}
	return outBuf.String(), errBuf.String()
}

func TestShellCompletions(t *testing.T) {
	dir := newTestPKI(t)
	svc := pcsctest.Use(t)
	card1 := pivtest.NewCard()
	card2 := pivtest.NewCard()
	svc.AddReader("Alpha Reader", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card1.Respond})
	svc.AddReader("Beta Reader", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card2.Respond})
	t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(pivtest.DefaultAdministrationKey))
	t.Setenv("PIV_PIN", "123456")

	// Enroll card1 completely so revoke --serial / --card have live card records.
	out, code := pivPKI(t, "-C", dir, "-r", "Alpha Reader", "enroll", "--cardholder", cardholder(t))
	if code != 0 {
		t.Fatalf("enroll card1 exits %d: %s", code, out)
	}
	finishedUUID := regexp.MustCompile(`Card UUID +(\S+)`).FindStringSubmatch(out)[1]

	// Start and stop an enrollment on card2 so enroll --resume has an unfinished journal.
	out, code = pivPKI(t, "-C", dir, "-r", "Beta Reader", "enroll",
		"--cardholder", cardholder(t),
		"--facial-image", photo(t, 900, 1200),
		"--max-object-size", "300")
	if code == 0 {
		t.Fatalf("expected card2 enrollment to stop:\n%s", out)
	}
	unfinishedUUID := regexp.MustCompile(`Card UUID +(\S+)`).FindStringSubmatch(out)[1]

	// Unset passphrase to guarantee dynamic completions NEVER prompt or require passphrases!
	unsetEnv(t, "PIV_PKI_PASSPHRASE")

	names := pki.DefaultNames(time.Now())

	// 1. Root persistent flags: --config, -C/--dir, -r/--reader.
	t.Run("root/config", func(t *testing.T) {
		got, _ := runComplete(t, "--config", "")
		for _, ext := range []string{"yaml", "yml", "toml", "json", ":8"} {
			if !strings.Contains(got, ext) {
				t.Errorf("--config completion missing %q:\n%s", ext, got)
			}
		}
	})
	t.Run("root/dir", func(t *testing.T) {
		got, _ := runComplete(t, "--dir", "")
		if !strings.Contains(got, ":16") {
			t.Errorf("--dir completion should use FilterDirs (:16):\n%s", got)
		}
	})
	t.Run("root/reader", func(t *testing.T) {
		for _, args := range [][]string{{"--reader", ""}, {"verify", "-r", ""}} {
			got, _ := runComplete(t, args...)
			for _, want := range []string{"Alpha Reader\treader 0", "Beta Reader\treader 1", ":4"} {
				if !strings.Contains(got, want) {
					t.Errorf("%v completion missing %q:\n%s", args, want, got)
				}
			}
		}
	})

	// 2. init flags (static + NoFileCompletions).
	t.Run("init/flags", func(t *testing.T) {
		got, _ := runComplete(t, "init", "--profile", "")
		for _, want := range []string{"piv\t", "piv-i\t", ":36"} {
			if !strings.Contains(got, want) {
				t.Errorf("init --profile missing %q:\n%s", want, got)
			}
		}
		for _, flag := range []string{"--algorithm", "--card-algorithm"} {
			got, _ := runComplete(t, "init", flag, "")
			for _, want := range []string{"p256\t", "p384\t", "rsa2048\t", "rsa3072\t", ":36"} {
				if !strings.Contains(got, want) {
					t.Errorf("init %s missing %q:\n%s", flag, want, got)
				}
			}
		}
		for _, flag := range []string{
			"--organization", "--country", "--base-url", "--agency-code",
			"--system-code", "--policy-arc", "--root", "--issuing-ca", "--content-signing",
		} {
			got, _ := runComplete(t, "init", flag, "")
			if !strings.Contains(got, ":4") {
				t.Errorf("init %s should disable file completions (:4):\n%s", flag, got)
			}
		}
	})

	// 3. ca ocsp-responder --issuer (dynamic PKI-backed via --dir, PIV_PKI_DIR, and --config).
	t.Run("ca/ocsp-responder/issuer", func(t *testing.T) {
		got, _ := runComplete(t, "-C", dir, "ca", "ocsp-responder", "--issuer", "")
		if !strings.Contains(got, names.IssuingCA+"\t") || strings.Contains(got, names.Root+"\t") || !strings.Contains(got, ":4") {
			t.Errorf("ca ocsp-responder --issuer unexpected:\n%s", got)
		}

		// Verify resolution via PIV_PKI_DIR env var when --dir is omitted.
		t.Setenv("PIV_PKI_DIR", dir)
		got, _ = runComplete(t, "ca", "ocsp-responder", "--issuer", "")
		if !strings.Contains(got, names.IssuingCA+"\t") {
			t.Errorf("ca ocsp-responder --issuer via PIV_PKI_DIR unexpected:\n%s", got)
		}
		unsetEnv(t, "PIV_PKI_DIR")

		// Verify resolution via --config file when --dir and PIV_PKI_DIR are omitted.
		cfgPath := filepath.Join(t.TempDir(), "pki.yaml")
		if err := os.WriteFile(cfgPath, []byte("dir: "+dir+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, _ = runComplete(t, "--config", cfgPath, "ca", "ocsp-responder", "--issuer", "")
		if !strings.Contains(got, names.IssuingCA+"\t") {
			t.Errorf("ca ocsp-responder --issuer via --config unexpected:\n%s", got)
		}
	})

	// 4. enroll flags (file, static, and dynamic --resume).
	t.Run("enroll/flags", func(t *testing.T) {
		got, _ := runComplete(t, "enroll", "--cardholder", "")
		if !strings.Contains(got, "json") || !strings.Contains(got, ":8") {
			t.Errorf("enroll --cardholder unexpected:\n%s", got)
		}

		got, _ = runComplete(t, "-C", dir, "enroll", "--resume", "")
		if !strings.Contains(got, unfinishedUUID+"\tA. Person") || !strings.Contains(got, ":4") {
			t.Errorf("enroll --resume missing unfinished UUID %s:\n%s", unfinishedUUID, got)
		}
		if strings.Contains(got, finishedUUID) {
			t.Errorf("enroll --resume should omit finished UUID %s:\n%s", finishedUUID, got)
		}

		got, _ = runComplete(t, "enroll", "--facial-image", "")
		for _, want := range []string{"jpg", "jpeg", "png", "jp2", "j2k", ":8"} {
			if !strings.Contains(got, want) {
				t.Errorf("enroll --facial-image missing %q:\n%s", want, got)
			}
		}

		got, _ = runComplete(t, "enroll", "--facial-format", "")
		for _, want := range []string{"jpeg2000\t", "jpeg\t", ":36"} {
			if !strings.Contains(got, want) {
				t.Errorf("enroll --facial-format missing %q:\n%s", want, got)
			}
		}

		got, _ = runComplete(t, "enroll", "--fingerprints", "")
		if !strings.Contains(got, ":0") {
			t.Errorf("enroll --fingerprints should allow any file (:0):\n%s", got)
		}

		got, _ = runComplete(t, "enroll", "--max-object-size", "")
		for _, want := range []string{"3052\t", "12704\t", ":36"} {
			if !strings.Contains(got, want) {
				t.Errorf("enroll --max-object-size missing %q:\n%s", want, got)
			}
		}

		got, _ = runComplete(t, "enroll", "--admin-algorithm", "")
		for _, want := range []string{"aes128\t", "aes192\t", "aes256\t", "3des\t", ":36"} {
			if !strings.Contains(got, want) {
				t.Errorf("enroll --admin-algorithm missing %q:\n%s", want, got)
			}
		}
	})

	// 5. serve --listen.
	t.Run("serve/listen", func(t *testing.T) {
		got, _ := runComplete(t, "serve", "--listen", "")
		for _, want := range []string{":8080\t", "127.0.0.1:8080\t", ":36"} {
			if !strings.Contains(got, want) {
				t.Errorf("serve --listen missing %q:\n%s", want, got)
			}
		}
	})

	// 6. revoke --reason, --serial, --card.
	t.Run("revoke/flags", func(t *testing.T) {
		got, _ := runComplete(t, "revoke", "--reason", "")
		for _, r := range pki.ReasonStrings() {
			if !strings.Contains(got, r+"\t") {
				t.Errorf("revoke --reason missing %q:\n%s", r, got)
			}
		}
		if !strings.Contains(got, ":36") {
			t.Errorf("revoke --reason should return NoFileComp|KeepOrder (:36):\n%s", got)
		}

		got, _ = runComplete(t, "-C", dir, "revoke", "--serial", "")
		if !strings.Contains(got, "\t9a: ") || strings.Contains(got, "\troot: ") || !strings.Contains(got, ":4") {
			t.Errorf("revoke --serial unexpected:\n%s", got)
		}

		got, _ = runComplete(t, "-C", dir, "revoke", "--card", "")
		if strings.Count(got, finishedUUID+"\t") != 1 || !strings.Contains(got, ":4") {
			t.Errorf("revoke --card should emit deduplicated card UUID %s once:\n%s", finishedUUID, got)
		}

		// Revoke finishedUUID and verify it disappears from revoke --card completions.
		t.Setenv("PIV_PKI_PASSPHRASE", "secret")
		if revOut, revCode := pivPKI(t, "-C", dir, "revoke", "--card", finishedUUID, "--reason", "superseded"); revCode != 0 {
			t.Fatalf("revoke --card failed (%d): %s", revCode, revOut)
		}
		unsetEnv(t, "PIV_PKI_PASSPHRASE")
		got, _ = runComplete(t, "-C", dir, "revoke", "--card", "")
		if strings.Contains(got, finishedUUID) {
			t.Errorf("revoke --card should omit already-revoked card %s:\n%s", finishedUUID, got)
		}
	})

	// 7. crl --ca, --days.
	t.Run("crl/flags", func(t *testing.T) {
		got, _ := runComplete(t, "-C", dir, "crl", "--ca", "")
		if !strings.Contains(got, names.Root+"\troot") || !strings.Contains(got, names.IssuingCA+"\tissuing") ||
			strings.Contains(got, names.ContentSigning) || !strings.Contains(got, ":4") {
			t.Errorf("crl --ca unexpected:\n%s", got)
		}

		got, _ = runComplete(t, "crl", "--days", "")
		for _, want := range []string{"7\t", "30\t", "90\t", ":36"} {
			if !strings.Contains(got, want) {
				t.Errorf("crl --days missing %q:\n%s", want, got)
			}
		}
	})

	// 8. All cobra.NoArgs leaf commands emit ShellCompDirectiveNoFileComp (:4).
	t.Run("noargs-nofilecomp", func(t *testing.T) {
		noArgsCmds := [][]string{
			{"init"},
			{"ca", "list"},
			{"ca", "ocsp-responder"},
			{"list"},
			{"enroll"},
			{"verify"},
			{"serve"},
			{"revoke"},
			{"crl"},
			{"readers"},
			{"config", "show"},
		}
		for _, cmdArgs := range noArgsCmds {
			got, _ := runComplete(t, append(cmdArgs, "")...)
			if !strings.Contains(got, ":4") {
				t.Errorf("%v positional completion should emit :4 (NoFileComp):\n%s", cmdArgs, got)
			}
		}
	})
}
