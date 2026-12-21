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
		t.Fatal("PEM should not be detected as TPM key blob")
	}
	if !IsTPMKeyBlob([]byte(`{"type":"tpm2-ecdsa-key","version":1}`)) {
		t.Fatal("expected TPM key blob detection")
	}
	if _, err := LoadTPMKey("", []byte(`{"type":"wrong","version":1}`)); err == nil {
		t.Fatal("expected error for wrong TPM key blob type")
	}
	if _, _, err := GenerateTPMKeyTransport(nil, "", nil); err == nil {
		t.Fatal("expected error for nil transport")
	}
}
