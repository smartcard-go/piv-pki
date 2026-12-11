package pkcs8

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"encoding/pem"
	"strings"
	"testing"
)

func TestDecryptRejectsExcessiveIterations(t *testing.T) {
	orig := Iterations
	Iterations = 1000
	t.Cleanup(func() { Iterations = orig })

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := Encrypt(key, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}

	block, _ := pem.Decode(enc)
	if block == nil {
		t.Fatal("missing PEM block")
	}
	var info encryptedPrivateKeyInfo
	if _, err := asn1.Unmarshal(block.Bytes, &info); err != nil {
		t.Fatal(err)
	}
	var params pbes2Params
	if _, err := asn1.Unmarshal(info.Algorithm.Parameters.FullBytes, &params); err != nil {
		t.Fatal(err)
	}
	var kdf pbkdf2Params
	if _, err := asn1.Unmarshal(params.KeyDerivationFunc.Parameters.FullBytes, &kdf); err != nil {
		t.Fatal(err)
	}
	kdf.IterationCount = 100_000_000
	kdfDER, err := asn1.Marshal(kdf)
	if err != nil {
		t.Fatal(err)
	}
	params.KeyDerivationFunc.Parameters = asn1.RawValue{FullBytes: kdfDER}
	paramsDER, err := asn1.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	info.Algorithm.Parameters = asn1.RawValue{FullBytes: paramsDER}
	infoDER, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	crafted := pem.EncodeToMemory(&pem.Block{Type: PEMType, Bytes: infoDER})

	if _, err := Decrypt(crafted, []byte("secret")); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Fatalf("Decrypt with 100M iterations = %v, want out of range error", err)
	}
}
