package cli

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv/pivtest"
)

// nonPIVCard returns 6A82 (file/application not found) for every APDU.
func nonPIVCard() *pcsctest.Card {
	return &pcsctest.Card{
		ATR: "\x3B\x00",
		Respond: func([]byte) ([]byte, error) {
			return []byte{0x6A, 0x82}, nil
		},
	}
}

func TestReadersCommand(t *testing.T) {
	isolateConfig(t)
	svc := pcsctest.Use(t)

	// 0 readers attached.
	out, code := pivPKI(t, "readers")
	if code != 0 || !strings.Contains(out, "no readers attached") {
		t.Errorf("readers (empty) exits %d: %s", code, out)
	}
	out, code = pivPKI(t, "--json", "readers")
	if code != 0 {
		t.Fatalf("readers --json (empty) exits %d: %s", code, out)
	}
	var rows []ReaderJSON
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("unmarshal empty readers: %v\n%s", err, out)
	}
	if len(rows) != 0 {
		t.Errorf("expected 0 readers, got %+v", rows)
	}

	// Empty reader + non-PIV card + generic PIV card.
	svc.AddReader("Empty Slot", nil)
	svc.AddReader("Foreign SmartCard", nonPIVCard())
	pivCard := pivtest.NewCard()
	svc.AddReader("Generic SP800-73 Reader", &pcsctest.Card{ATR: "\x3B\xFD", Respond: pivCard.Respond})

	out, code = pivPKI(t, "readers")
	if code != 0 {
		t.Fatalf("readers text exits %d: %s", code, out)
	}
	for _, want := range []string{"Empty Slot", "no card", "Foreign SmartCard", "no PIV application", "Generic SP800-73 Reader", "PIV card"} {
		if !strings.Contains(out, want) {
			t.Errorf("readers text missing %q:\n%s", want, out)
		}
	}

	out, code = pivPKI(t, "--json", "readers")
	if code != 0 {
		t.Fatalf("readers json exits %d: %s", code, out)
	}
	rows = nil
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("unmarshal readers: %v\n%s", err, out)
	}
	if len(rows) != 3 {
		t.Fatalf("expected 3 readers, got %+v", rows)
	}
	if rows[0].Status != "no card" || rows[0].PIV != "" {
		t.Errorf("row 0 = %+v", rows[0])
	}
	if rows[1].Status != "no PIV application" || rows[1].PIV != "" {
		t.Errorf("row 1 = %+v", rows[1])
	}
	if rows[2].PIV == "" || rows[2].Status != "" {
		t.Errorf("row 2 = %+v", rows[2])
	}
}

func TestMultiReaderSelection(t *testing.T) {
	dir := newTestPKI(t)
	svc := pcsctest.Use(t)
	t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(pivtest.DefaultAdministrationKey))
	t.Setenv("PIV_PIN", "123456")

	// Empty reader + non-PIV reader + 1 generic PIV card -> auto-selects the PIV card.
	svc.AddReader("Empty Reader", nil)
	svc.AddReader("Non-PIV Reader", nonPIVCard())
	card1 := pivtest.NewCard()
	svc.AddReader("Reader 1", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card1.Respond})

	out, code := pivPKI(t, "-C", dir, "enroll", "--cardholder", cardholder(t))
	if code != 0 {
		t.Fatalf("auto-select enroll exits %d: %s", code, out)
	}
	if !strings.Contains(out, "Card in Reader 1, for A. Person") {
		t.Errorf("expected auto-selection of Reader 1:\n%s", out)
	}

	out, code = pivPKI(t, "-C", dir, "verify", "--no-pin")
	if code != 0 || !strings.Contains(out, "in Reader 1:") {
		t.Fatalf("auto-select verify exits %d:\n%s", code, out)
	}

	// Add a second PIV card with a colliding prefix name ("Reader 10").
	card2 := pivtest.NewCard()
	svc.AddReader("Reader 10", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card2.Respond})

	// Without -r/--reader, 2 PIV cards must fail with ExitUsage listing both readers.
	out, code = pivPKI(t, "-C", dir, "verify", "--no-pin")
	if code != clierr.ExitUsage {
		t.Errorf("2 PIV cards without -r: exit %d, want %d; out:\n%s", code, clierr.ExitUsage, out)
	}
	if !strings.Contains(out, "Reader 1") || !strings.Contains(out, "Reader 10") {
		t.Errorf("ambiguity error should list readers:\n%s", out)
	}

	// Exact name match resolves "Reader 1" even though "Reader 10" shares the prefix.
	out, code = pivPKI(t, "-C", dir, "-r", "Reader 1", "verify", "--no-pin")
	if code != 0 || !strings.Contains(out, "in Reader 1:") {
		t.Errorf("exact match -r 'Reader 1' exits %d:\n%s", code, out)
	}

	// 0-based numeric index selects Reader 1 (index 2).
	out, code = pivPKI(t, "-C", dir, "-r", "2", "verify", "--no-pin")
	if code != 0 || !strings.Contains(out, "in Reader 1:") {
		t.Errorf("index match -r 2 exits %d:\n%s", code, out)
	}

	// Out-of-range numeric index fails with ExitUsage.
	out, code = pivPKI(t, "-C", dir, "-r", "99", "verify", "--no-pin")
	if code != clierr.ExitUsage {
		t.Errorf("out-of-range index -r 99: exit %d, want %d; out:\n%s", code, clierr.ExitUsage, out)
	}

	// Unique case-insensitive substring selects Reader 10 (enroll then verify).
	out, code = pivPKI(t, "-C", dir, "-r", "rEaDeR 10", "enroll", "--cardholder", cardholder(t))
	if code != 0 || !strings.Contains(out, "Card in Reader 10, for A. Person") {
		t.Fatalf("case-insensitive substring enroll exits %d:\n%s", code, out)
	}
	out, code = pivPKI(t, "-C", dir, "--reader", "der 10", "verify", "--no-pin")
	if code != 0 || !strings.Contains(out, "in Reader 10:") {
		t.Errorf("unique substring --reader 'der 10' exits %d:\n%s", code, out)
	}

	// Ambiguous substring fails with ExitUsage.
	out, code = pivPKI(t, "-C", dir, "-r", "reader", "verify", "--no-pin")
	if code != clierr.ExitUsage {
		t.Errorf("ambiguous substring -r reader: exit %d, want %d; out:\n%s", code, clierr.ExitUsage, out)
	}
}

func TestEnrollResumeEmitsReaderFlag(t *testing.T) {
	dir := newTestPKI(t)
	svc := pcsctest.Use(t)
	card := pivtest.NewCard()
	svc.AddReader("TargetReader", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card.Respond})
	t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(pivtest.DefaultAdministrationKey))
	t.Setenv("PIV_PIN", "123456")

	out, code := pivPKI(t, "--dir", dir, "-r", "TargetReader", "enroll",
		"--cardholder", cardholder(t),
		"--facial-image", photo(t, 900, 1200),
		"--max-object-size", "300")
	if code == 0 {
		t.Fatalf("expected enroll to stop for 300-byte facial image:\n%s", out)
	}
	if !strings.Contains(out, "piv-pki enroll --resume ") || !strings.Contains(out, "--reader TargetReader") {
		t.Errorf("resume instructions should include --reader TargetReader:\n%s", out)
	}
}

func TestEnrollResumeQuotesReaderWithSpaces(t *testing.T) {
	dir := newTestPKI(t)
	svc := pcsctest.Use(t)
	card1 := pivtest.NewCard()
	card2 := pivtest.NewCard()
	svc.AddReader("Reader 1", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card1.Respond})
	svc.AddReader("Reader 2", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card2.Respond})
	t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(pivtest.DefaultAdministrationKey))
	t.Setenv("PIV_PIN", "123456")

	img := photo(t, 900, 1200)
	out, code := pivPKI(t, "--dir", dir, "-r", "Reader 1", "enroll",
		"--cardholder", cardholder(t),
		"--facial-image", img,
		"--max-object-size", "300")
	if code == 0 {
		t.Fatalf("expected enroll to stop for 300-byte facial image:\n%s", out)
	}
	if !strings.Contains(out, "--reader 'Reader 1'") {
		t.Errorf("resume instructions should shell-quote --reader 'Reader 1':\n%s", out)
	}
	if strings.Contains(out, "--reader Reader 1") {
		t.Errorf("resume instructions must not emit unquoted --reader Reader 1:\n%s", out)
	}

	m := regexp.MustCompile(`piv-pki enroll --resume (\S+)`).FindStringSubmatch(out)
	if len(m) != 2 {
		t.Fatalf("resume UUID missing from output:\n%s", out)
	}
	resumed, code := pivPKI(t, "--dir", dir, "enroll",
		"--resume", m[1],
		"--reader", "Reader 1",
		"--facial-image", img,
		"--max-object-size", "12704")
	if code != 0 {
		t.Fatalf("resumed enroll with --reader 'Reader 1' exits %d:\n%s", code, resumed)
	}
	if !strings.Contains(resumed, "Card in Reader 1, for A. Person:") || !strings.Contains(resumed, "Enrolled.") {
		t.Errorf("resumed enroll output unexpected:\n%s", resumed)
	}
}

func TestShellQuote(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want string
	}{
		{"300", "300"},
		{"TargetReader", "TargetReader"},
		{"/tmp/foo/photo.png", "/tmp/foo/photo.png"},
		{"Reader 1", "'Reader 1'"},
		{"/tmp/my photos/alice.png", "'/tmp/my photos/alice.png'"},
		{"", "''"},
		{"a'b", `'a'\''b'`},
		{`a"b`, `'a"b'`},
		{"$HOME", "'$HOME'"},
		{"$(id)", "'$(id)'"},
		{"a`id`", "'a`id`'"},
		{"a!b", "'a!b'"},
		{"a;b", "'a;b'"},
		{`a\b`, `'a\b'`},
		{"Reader\t1", "'Reader\t1'"},
		{"Reader\n1", "'Reader\n1'"},
	}
	for _, tc := range cases {
		if got := shellQuote(tc.in); got != tc.want {
			t.Errorf("shellQuote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestAPDUTraceRedactsSecrets(t *testing.T) {
	dir := newTestPKI(t)
	svc := pcsctest.Use(t)
	card := pivtest.NewCard()
	svc.AddReader("Trace Reader", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card.Respond})

	const pin = "123456"
	adminHex := strings.ToUpper(hex.EncodeToString(pivtest.DefaultAdministrationKey))
	pinHex := strings.ToUpper(hex.EncodeToString([]byte(pin)))

	t.Setenv("PIV_ADMIN_KEY", adminHex)
	t.Setenv("PIV_PIN", pin)

	var stdout, stderr bytes.Buffer
	code := Execute(t.Context(), []string{"-C", dir, "--trace", "enroll", "--cardholder", cardholder(t)}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("enroll --trace exits %d:\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}

	trace := stderr.String()
	// Verify APDU traffic was logged.
	if !strings.Contains(trace, "> 00 A4 04 00") {
		t.Errorf("trace missing SELECT PIV APDU:\n%s", trace)
	}
	// Verify secret redaction markers appear for VERIFY, GENERAL AUTHENTICATE (9B), and PUT DATA PrintedInformation.
	if !strings.Contains(trace, "> 00 20 00 80 (") || !strings.Contains(trace, "bytes, secret)") {
		t.Errorf("trace missing redacted VERIFY APDU:\n%s", trace)
	}
	foundRedactedAdminAuth := false
	for line := range strings.SplitSeq(trace, "\n") {
		if strings.HasPrefix(line, "> 00 87 ") && strings.Contains(line, " 9B (") && strings.Contains(line, "bytes, secret)") {
			foundRedactedAdminAuth = true
			break
		}
	}
	if !foundRedactedAdminAuth {
		t.Errorf("trace missing redacted GENERAL AUTHENTICATE (9B) APDU:\n%s", trace)
	}
	// Verify raw PIN bytes and raw admin key never leak into trace output.
	if strings.Contains(trace, pinHex) {
		t.Errorf("trace leaked raw PIN hex %s:\n%s", pinHex, trace)
	}
	if strings.Contains(trace, adminHex) {
		t.Errorf("trace leaked raw admin key hex %s:\n%s", adminHex, trace)
	}
}
