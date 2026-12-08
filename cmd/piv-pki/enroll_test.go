package main

import (
	"encoding/hex"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/smartcard-go/jpeg2000"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv/pivtest"
)

// photo writes a photograph of w by h pixels as PNG, and is its path.
func photo(t *testing.T, w, h int) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.RGBA{uint8(80 + x*120/w), uint8(90 + y*100/h), 150, 0xFF})
		}
	}
	path := filepath.Join(t.TempDir(), "photo.png")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		t.Fatal(err)
	}
	return path
}

func cardholder(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a.person.json")
	const f = `{
  "name": "A. Person",
  "email": "a.person@example.com",
  "fascn": {"credential_number": "001234", "org_category": "1", "org_identifier": "1234", "association": "1"}
}`
	if err := os.WriteFile(path, []byte(f), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEnroll(t *testing.T) {
	dir := newTestPKI(t)
	svc := pcsctest.Use(t)
	card := pivtest.NewCard()
	svc.AddReader("Reader 0", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card.Respond})
	t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(pivtest.DefaultAdministrationKey))
	t.Setenv("PIV_PIN", "123456")

	out, code := pivPKI(t, "--dir", dir, "enroll", "--cardholder", cardholder(t), "--facial-image", photo(t, 900, 1200), "--test-fingerprints")
	if code != 0 {
		t.Fatalf("enroll exits %d: %s", code, out)
	}
	t.Log("\n" + out)
	for _, want := range []string{"Card in Reader 0, for A. Person", "Facial image     480x640", "security-object", "Enrolled."} {
		if !strings.Contains(out, want) {
			t.Errorf("enroll does not say %q:\n%s", want, out)
		}
	}
	uuid := regexp.MustCompile(`Card UUID +(\S+)`).FindStringSubmatch(out)
	if uuid == nil {
		t.Fatalf("no Card UUID in:\n%s", out)
	}

	list, _ := pivPKI(t, "--dir", dir, "list")
	if n := strings.Count(list, " 9a ") + strings.Count(list, " 9c ") + strings.Count(list, " 9d ") + strings.Count(list, " 9e "); n != 4 {
		t.Errorf("list shows %d card certificates:\n%s", n, list)
	}
	if out, code := pivPKI(t, "--dir", dir, "enroll", "--resume", uuid[1]); code == 0 || !strings.Contains(out, "enrolled already") {
		t.Errorf("resuming a card enrolled exits %d: %s", code, out)
	}
	if out, code := pivPKI(t, "--dir", dir, "enroll"); code == 0 {
		t.Errorf("enroll with no cardholder: %s", out)
	}
}

// A photograph in JPEG 2000 goes on the card as JPEG 2000, or as JPEG.
func TestEnrollJPEG2000Photo(t *testing.T) {
	dir := newTestPKI(t)
	svc := pcsctest.Use(t)
	t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(pivtest.DefaultAdministrationKey))
	t.Setenv("PIV_PIN", "123456")
	jp2 := jpeg2000Photo(t, 600, 800)
	for i, format := range []string{"jpeg2000", "jpeg"} {
		card := pivtest.NewCard()
		reader := fmt.Sprintf("Reader %d", i)
		svc.AddReader(pcsc.Reader(reader), &pcsctest.Card{ATR: "\x3B\xFD", Respond: card.Respond})
		out, code := pivPKI(t, "--dir", dir, "enroll", "--reader", reader, "--cardholder", cardholder(t),
			"--facial-image", jp2, "--facial-format", format, "--test-fingerprints")
		if code != 0 {
			t.Fatalf("%s: enroll exits %d: %s", format, code, out)
		}
		if want := "480x640, " + format + " quality"; !strings.Contains(out, want) {
			t.Errorf("%s: enroll does not say %q:\n%s", format, want, out)
		}
	}
	if out, code := pivPKI(t, "--dir", dir, "enroll", "--reader", "Reader 0", "--cardholder", cardholder(t),
		"--facial-image", jp2, "--facial-format", "png"); code == 0 {
		t.Errorf("a facial image stored as PNG: %s", out)
	}
}

// jpeg2000Photo writes a photograph of w by h pixels as JPEG 2000, and is its
// path.
func jpeg2000Photo(t *testing.T, w, h int) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.RGBA{uint8(80 + x*120/w), uint8(90 + y*100/h), 150, 0xFF})
		}
	}
	path := filepath.Join(t.TempDir(), "photo.jp2")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := jpeg2000.Encode(f, img, nil); err != nil {
		t.Fatal(err)
	}
	return path
}

// An enrollment that stops says what it did, and how to resume it.
func TestEnrollStops(t *testing.T) {
	dir := newTestPKI(t)
	svc := pcsctest.Use(t)
	card := pivtest.NewCard()
	svc.AddReader("Reader 0", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card.Respond})
	t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(pivtest.DefaultAdministrationKey))
	t.Setenv("PIV_PIN", "123456")
	out, code := pivPKI(t, "--dir", dir, "enroll", "--cardholder", cardholder(t), "--facial-image", photo(t, 900, 1200),
		"--max-object-size", "300", "--test-fingerprints")
	if code == 0 {
		t.Fatalf("a facial image in 300 bytes: %s", out)
	}
	for _, want := range []string{
		"Card UUID", "Steps done       key-9a, key-9c, key-9d, key-9e, capability-container, chuid, printed-information",
		"piv-pki enroll --resume ", "--facial-image ", "--max-object-size 300", "--test-fingerprints",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the stopped enrollment does not say %q:\n%s", want, out)
		}
	}
}

// A card enrolled verifies, with the PIN or without; one revoked fails.
func TestVerify(t *testing.T) {
	dir := newTestPKI(t)
	svc := pcsctest.Use(t)
	card := pivtest.NewCard()
	svc.AddReader("Reader 0", &pcsctest.Card{ATR: "\x3B\xFD", Respond: card.Respond})
	t.Setenv("PIV_ADMIN_KEY", hex.EncodeToString(pivtest.DefaultAdministrationKey))
	t.Setenv("PIV_PIN", "123456")
	out, code := pivPKI(t, "--dir", dir, "enroll", "--cardholder", cardholder(t), "--facial-image", photo(t, 600, 800), "--test-fingerprints")
	if code != 0 {
		t.Fatalf("enroll exits %d: %s", code, out)
	}
	id := regexp.MustCompile(`Card UUID +(\S+)`).FindStringSubmatch(out)[1]

	out, code = pivPKI(t, "--dir", dir, "verify")
	if code != 0 || !strings.Contains(out, "pass  9A PKI-AUTH") || strings.Contains(out, "fail") {
		t.Errorf("verify exits %d:\n%s", code, out)
	}
	t.Log("\n" + out)
	if out, code := pivPKI(t, "--dir", dir, "verify", "--no-pin"); code != 0 || !strings.Contains(out, "skip  security object") {
		t.Errorf("verify --no-pin exits %d:\n%s", code, out)
	}
	if _, code := pivPKI(t, "--dir", dir, "revoke", "--card", id, "--reason", "key-compromise"); code != 0 {
		t.Fatal("revoke failed")
	}
	if out, code := pivPKI(t, "--dir", dir, "verify", "--no-pin"); code == 0 || !strings.Contains(out, "fail  9A status") {
		t.Errorf("verify of a revoked card exits %d:\n%s", code, out)
	}
}
