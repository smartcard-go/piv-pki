package keystore

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestTPMSealValidation(t *testing.T) {
	if _, err := SealToTPMTransport(nil, nil); err == nil {
		t.Fatal("expected error for empty secret")
	}
	tooLong := bytes.Repeat([]byte("a"), MaxTPMSecretLen+1)
	if _, err := SealToTPMTransport(nil, tooLong); err == nil {
		t.Fatal("expected error for oversized secret")
	}
}

func TestTPMUnsealValidation(t *testing.T) {
	if _, err := UnsealFromTPMTransport(nil, []byte("not-json")); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	badVer, err := json.Marshal(TPMSealedBlob{Version: 99})
	if err != nil {
		t.Fatalf("marshal badVer: %v", err)
	}
	if _, err := UnsealFromTPMTransport(nil, badVer); err == nil || !strings.Contains(err.Error(), "unsupported TPM sealed blob version") {
		t.Fatalf("expected version error, got %v", err)
	}
	badPub, err := json.Marshal(TPMSealedBlob{Version: 1, Public: []byte{0xff}})
	if err != nil {
		t.Fatalf("marshal badPub: %v", err)
	}
	if _, err := UnsealFromTPMTransport(nil, badPub); err == nil {
		t.Fatal("expected error for malformed public blob")
	}
}

func TestTPMKeyBlobValidation(t *testing.T) {
	if IsTPMKeyBlob([]byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
		t.Fatal("PKCS#8 PEM should not be detected as TSS2 key")
	}
	if !IsTPMKeyBlob([]byte("-----BEGIN TSS2 PRIVATE KEY-----\nAAAA\n-----END TSS2 PRIVATE KEY-----")) {
		t.Fatal("expected TSS2 PRIVATE KEY PEM detection")
	}
	if _, err := LoadTPMKey("", []byte("not-a-tss2-pem")); err == nil {
		t.Fatal("expected error for invalid TSS2 PEM")
	}
	if _, _, err := GenerateTPMKeyTransport(nil, "", nil); err == nil {
		t.Fatal("expected error for nil transport")
	}
}
