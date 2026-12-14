package pkcs8

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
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

func TestUnpadEdgeCases(t *testing.T) {
	// Valid padding of every length 1..16.
	for padLen := 1; padLen <= 16; padLen++ {
		msg := bytes.Repeat([]byte{'A'}, 16-padLen)
		padded := pad(msg, 16)
		got, ok := unpad(padded, 16)
		if !ok || !bytes.Equal(got, msg) {
			t.Fatalf("padLen=%d: unpad = (%q, %v), want (%q, true)", padLen, got, ok, msg)
		}
	}
	// Invalid padding values and corrupted padding bytes.
	for _, bad := range [][]byte{
		nil,
		{1, 2, 3},                                       // not block multiple
		append(bytes.Repeat([]byte{'A'}, 15), 0),        // 0 padding
		append(bytes.Repeat([]byte{'A'}, 15), 17),       // > block size
		append(bytes.Repeat([]byte{'A'}, 14), 0x01, 02), // mismatched pad byte
	} {
		if _, ok := unpad(bad, 16); ok {
			t.Errorf("unpad(%x) unexpectedly succeeded", bad)
		}
	}
}

func TestDecryptRejectsWeakSaltAndTrailingASN1(t *testing.T) {
	shortSaltKDF, err := asn1.Marshal(pbkdf2Params{
		Salt:           []byte{1, 2, 3, 4}, // < 8 bytes
		IterationCount: 1000,
		PRF:            pkix.AlgorithmIdentifier{Algorithm: oidHMACSHA256, Parameters: asn1.NullRawValue},
	})
	if err != nil {
		t.Fatal(err)
	}
	ivDER, _ := asn1.Marshal(make([]byte, 16))
	params, _ := asn1.Marshal(pbes2Params{
		KeyDerivationFunc: pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: shortSaltKDF}},
		EncryptionScheme:  pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}},
	})
	info, _ := asn1.Marshal(encryptedPrivateKeyInfo{
		Algorithm:     pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: params}},
		EncryptedData: make([]byte, 16),
	})
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: PEMType, Bytes: info})
	if _, err := Decrypt(pemBytes, []byte("secret")); err == nil {
		t.Fatal("Decrypt accepted PBKDF2 salt shorter than 8 bytes")
	}

	// Trailing bytes inside PBES2 parameters must be rejected.
	goodSaltKDF, _ := asn1.Marshal(pbkdf2Params{
		Salt:           make([]byte, 16),
		IterationCount: 1000,
		PRF:            pkix.AlgorithmIdentifier{Algorithm: oidHMACSHA256, Parameters: asn1.NullRawValue},
	})
	paramsWithJunk, _ := asn1.Marshal(pbes2Params{
		KeyDerivationFunc: pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: append(goodSaltKDF, 0x05, 0x00)}},
		EncryptionScheme:  pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}},
	})
	info2, _ := asn1.Marshal(encryptedPrivateKeyInfo{
		Algorithm:     pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: paramsWithJunk}},
		EncryptedData: make([]byte, 16),
	})
	pemBytes2 := pem.EncodeToMemory(&pem.Block{Type: PEMType, Bytes: info2})
	if _, err := Decrypt(pemBytes2, []byte("secret")); err == nil {
		t.Fatal("Decrypt accepted trailing bytes in PBKDF2 parameters")
	}
}
