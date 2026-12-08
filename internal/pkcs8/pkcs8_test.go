package pkcs8

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Encrypt(key, []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decrypt(b, []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	if !key.Equal(got) {
		t.Error("the decrypted key is not the key")
	}
	if _, err := Decrypt(b, []byte("wrong horse")); !errors.Is(err, ErrPassphrase) {
		t.Errorf("a wrong passphrase: %v", err)
	}
	if _, err := Encrypt(key, nil); err == nil {
		t.Error("an empty passphrase was taken")
	}
}

// OpenSSL reads what Encrypt writes, and Decrypt reads what OpenSSL writes.
func TestOpenSSL(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("no openssl")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Encrypt(key, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	enc := filepath.Join(dir, "enc.pem")
	if err := os.WriteFile(enc, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), openssl, "pkcs8", "-in", enc, "-passin", "pass:secret", "-out", filepath.Join(dir, "plain.pem")).CombinedOutput(); err != nil {
		t.Fatalf("openssl does not read it: %v\n%s", err, out)
	}
	back := filepath.Join(dir, "back.pem")
	if out, err := exec.CommandContext(t.Context(), openssl, "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256",
		"-in", filepath.Join(dir, "plain.pem"), "-passout", "pass:secret", "-out", back).CombinedOutput(); err != nil {
		t.Fatalf("openssl does not write it: %v\n%s", err, out)
	}
	b, err = os.ReadFile(back)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decrypt(b, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if !key.Equal(got) {
		t.Error("OpenSSL's key is not the key")
	}
}
