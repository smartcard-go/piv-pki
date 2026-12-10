package cli

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv/pivtest"

	pki "github.com/smartcard-go/piv-pki"
)

func TestExitCodes(t *testing.T) {
	dir := newTestPKI(t)

	// ExitUsage (2): syntax errors, unknown commands/flags, flag validation errors.
	usageCases := map[string][]string{
		"unknown command":       {"nope"},
		"unknown flag":          {"list", "--bogus"},
		"missing org":           {"-C", t.TempDir(), "init"},
		"invalid profile":       {"-C", t.TempDir(), "init", "-o", "O", "--profile", "bogus"},
		"invalid algorithm":     {"-C", t.TempDir(), "init", "-o", "O", "--agency-code", "1234", "--system-code", "5678", "--algorithm", "md5"},
		"revoke none":           {"-C", dir, "revoke"},
		"revoke both":           {"-C", dir, "revoke", "--serial", "1", "--card", "2"},
		"revoke invalid reason": {"-C", dir, "revoke", "--serial", "1", "--reason", "boredom"},
		"crl non-positive days": {"-C", dir, "crl", "--days", "0"},
		"enroll neither":        {"-C", dir, "enroll"},
		"enroll bad format":     {"-C", dir, "enroll", "--cardholder", cardholder(t), "--facial-format", "bmp"},
		"enroll bad admin alg":  {"-C", dir, "enroll", "--cardholder", cardholder(t), "--admin-algorithm", "des"},
	}
	t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(pivtest.DefaultAdministrationKey))
	t.Setenv("PIV_PIN", "123456")
	for name, args := range usageCases {
		t.Run("usage/"+name, func(t *testing.T) {
			out, code := pivPKI(t, args...)
			if code != clierr.ExitUsage {
				t.Errorf("%s: exit code = %d, want %d (ExitUsage); out:\n%s", name, code, clierr.ExitUsage, out)
			}
		})
	}

	// ExitNoCard (3): no readers, empty reader, non-PIV card.
	svc := pcsctest.Use(t)
	if out, code := pivPKI(t, "-C", dir, "verify"); code != clierr.ExitNoCard {
		t.Errorf("no readers: exit %d, want %d (ExitNoCard); out:\n%s", code, clierr.ExitNoCard, out)
	}
	svc.AddReader("Empty", nil)
	if out, code := pivPKI(t, "-C", dir, "verify"); code != clierr.ExitNoCard {
		t.Errorf("empty reader: exit %d, want %d (ExitNoCard); out:\n%s", code, clierr.ExitNoCard, out)
	}
	svc.AddReader("NonPIV", nonPIVCard())
	if out, code := pivPKI(t, "-C", dir, "-r", "NonPIV", "verify"); code != clierr.ExitNoCard {
		t.Errorf("non-PIV reader: exit %d, want %d (ExitNoCard); out:\n%s", code, clierr.ExitNoCard, out)
	}

	// ExitAuth (4): missing passphrase with no terminal, wrong passphrase, wrong admin key.
	t.Run("auth/no-terminal", func(t *testing.T) {
		unsetEnv(t, "PIV_PKI_PASSPHRASE")
		out, code := pivPKI(t, "-C", dir, "crl")
		if code != clierr.ExitAuth {
			t.Errorf("no passphrase: exit %d, want %d (ExitAuth); out:\n%s", code, clierr.ExitAuth, out)
		}
		if !strings.Contains(out, "PIV_PKI_PASSPHRASE") {
			t.Errorf("no passphrase error missing env hint:\n%s", out)
		}
	})
	t.Run("auth/wrong-passphrase", func(t *testing.T) {
		t.Setenv("PIV_PKI_PASSPHRASE", "wrong-passphrase")
		out, code := pivPKI(t, "-C", dir, "crl")
		if code != clierr.ExitAuth {
			t.Errorf("wrong passphrase: exit %d, want %d (ExitAuth); out:\n%s", code, clierr.ExitAuth, out)
		}
	})

	// Enroll a card, then test wrong PIN (ExitAuth), revoke twice (ExitRevoked), and verify revoked (ExitNotVerified).
	card := pivtest.NewCard()
	svc.AddReader("PIV Reader", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card.Respond})

	t.Run("auth/wrong-pin", func(t *testing.T) {
		t.Setenv("PIV_PIN", "000000")
		out, code := pivPKI(t, "-C", dir, "-r", "PIV Reader", "enroll", "--cardholder", cardholder(t))
		if code != clierr.ExitAuth {
			t.Errorf("wrong PIN: exit %d, want %d (ExitAuth); out:\n%s", code, clierr.ExitAuth, out)
		}
	})

	out, code := pivPKI(t, "-C", dir, "-r", "PIV Reader", "enroll", "--cardholder", cardholder(t))
	if code != 0 {
		t.Fatalf("enroll exits %d: %s", code, out)
	}
	id := regexp.MustCompile(`Card UUID +(\S+)`).FindStringSubmatch(out)[1]

	// Pick one card certificate serial to revoke twice -> ExitRevoked (6).
	listOut, code := pivPKI(t, "-C", dir, "--json", "list")
	if code != 0 {
		t.Fatalf("list exits %d: %s", code, listOut)
	}
	var rs []pki.Record
	if err := json.Unmarshal([]byte(listOut), &rs); err != nil {
		t.Fatal(err)
	}
	var cardSerial string
	for i := range rs {
		if rs[i].CardUUID == id {
			cardSerial = rs[i].Serial
			break
		}
	}
	if cardSerial == "" {
		t.Fatalf("no card certificate found for %s", id)
	}
	if out, code := pivPKI(t, "-C", dir, "revoke", "--serial", cardSerial, "--reason", "superseded"); code != 0 {
		t.Fatalf("first revoke exits %d: %s", code, out)
	}
	if out, code := pivPKI(t, "-C", dir, "revoke", "--serial", cardSerial, "--reason", "superseded"); code != clierr.ExitRevoked {
		t.Errorf("second revoke: exit %d, want %d (ExitRevoked); out:\n%s", code, clierr.ExitRevoked, out)
	}

	// Verify revoked card -> ExitNotVerified (5).
	if out, code := pivPKI(t, "-C", dir, "-r", "PIV Reader", "verify", "--no-pin"); code != clierr.ExitNotVerified {
		t.Errorf("verify revoked card: exit %d, want %d (ExitNotVerified); out:\n%s", code, clierr.ExitNotVerified, out)
	}
}

func TestPrompterPassphraseFlows(t *testing.T) {
	isolateConfig(t)
	unsetEnv(t, "PIV_PKI_PASSPHRASE")

	// Double-entry confirmation on init + caching across authorities.
	t.Run("confirm-and-mismatch", func(t *testing.T) {
		var prompts []string
		responses := [][]byte{[]byte("first"), []byte("different")}
		idx := 0
		var out bytes.Buffer
		app := &App{
			Out: &out,
			Err: &out,
			Prompter: termio.Prompter{
				AskSecret: func(p string) ([]byte, error) {
					prompts = append(prompts, p)
					r := bytes.Clone(responses[idx])
					idx++
					return r, nil
				},
			},
		}
		err := app.Execute(t.Context(), []string{"-C", t.TempDir(), "init", "-o", "Org", "--agency-code", "1234", "--system-code", "5678"})
		if err == nil {
			t.Fatal("expected mismatch error")
		}
		if clierr.ExitCode(err, pivPKIClassifier) != clierr.ExitUsage {
			t.Errorf("mismatch exit code = %d, want %d; err: %v", clierr.ExitCode(err, pivPKIClassifier), clierr.ExitUsage, err)
		}
		if len(prompts) != 2 {
			t.Errorf("expected 2 prompts for confirmation, got %d: %v", len(prompts), prompts)
		}
	})

	// Empty passphrase is rejected with ExitUsage.
	t.Run("empty-passphrase", func(t *testing.T) {
		var out bytes.Buffer
		app := &App{
			Out: &out,
			Err: &out,
			Prompter: termio.Prompter{
				AskSecret: func(string) ([]byte, error) { return []byte{}, nil },
			},
		}
		err := app.Execute(t.Context(), []string{"-C", t.TempDir(), "init", "-o", "Org", "--agency-code", "1234", "--system-code", "5678"})
		if err == nil || clierr.ExitCode(err, pivPKIClassifier) != clierr.ExitUsage {
			t.Errorf("empty passphrase: err = %v, code = %d, want ExitUsage", err, clierr.ExitCode(err, pivPKIClassifier))
		}
	})

	// No terminal maps to clierr.ErrNoTerminal -> ExitAuth.
	t.Run("no-terminal", func(t *testing.T) {
		var out bytes.Buffer
		app := &App{
			Out: &out,
			Err: &out,
			Prompter: termio.Prompter{
				AskSecret: func(string) ([]byte, error) { return nil, clierr.ErrNoTerminal },
			},
		}
		err := app.Execute(t.Context(), []string{"-C", t.TempDir(), "init", "-o", "Org", "--agency-code", "1234", "--system-code", "5678"})
		if !errors.Is(err, clierr.ErrNoTerminal) || clierr.ExitCode(err, pivPKIClassifier) != clierr.ExitAuth {
			t.Errorf("no terminal: err = %v, code = %d, want ErrNoTerminal/ExitAuth", err, clierr.ExitCode(err, pivPKIClassifier))
		}
	})

	// Happy path: init prompts twice per key (3 authorities + OCSP = 4 keys => 8 prompts) and succeeds.
	t.Run("confirm-and-cache", func(t *testing.T) {
		prompts := 0
		var out bytes.Buffer
		dir := t.TempDir()
		app := &App{
			Out: &out,
			Err: &out,
			Prompter: termio.Prompter{
				AskSecret: func(string) ([]byte, error) {
					prompts++
					return []byte("topsecret"), nil
				},
			},
		}
		if err := app.Execute(t.Context(), []string{"-C", dir, "init", "-o", "Org", "--agency-code", "1234", "--system-code", "5678"}); err != nil {
			t.Fatalf("interactive init failed: %v\n%s", err, out.String())
		}
		if prompts < 6 || prompts%2 != 0 {
			t.Errorf("expected paired confirmation prompts for authorities, got %d", prompts)
		}

		// Subsequent crl prompts once per CA (2 CAs: root + issuing), cached without re-prompting.
		prompts = 0
		out.Reset()
		if err := app.Execute(t.Context(), []string{"-C", dir, "crl"}); err != nil {
			t.Fatalf("interactive crl failed: %v\n%s", err, out.String())
		}
		if prompts != 2 {
			t.Errorf("expected 2 prompts for 2 CAs during crl, got %d", prompts)
		}
	})
}
