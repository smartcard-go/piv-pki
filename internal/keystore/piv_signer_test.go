package keystore

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

func TestPIVSignerAndHandleRoundTrip(t *testing.T) {
	ctx := context.Background()

	// Verify PEM handle round-trip
	rawPEM, err := MarshalPIVKeyHandle(PIVKeyHandle{Reader: "Yubico", Slot: "9c"})
	if err != nil {
		t.Fatalf("MarshalPIVKeyHandle: %v", err)
	}
	if !IsPIVKeyPEM(rawPEM) {
		t.Fatal("expected IsPIVKeyPEM to be true")
	}
	parsed, err := ParsePIVKeyHandle(rawPEM)
	if err != nil {
		t.Fatalf("ParsePIVKeyHandle: %v", err)
	}
	if parsed.Reader != "Yubico" || parsed.Slot != "9c" {
		t.Fatalf("unexpected handle: %+v", parsed)
	}
	slot, err := ParsePIVSlot(parsed.Slot)
	if err != nil || slot != piv.SlotSignature {
		t.Fatalf("ParsePIVSlot(9c) = (%v, %v), want SlotSignature", slot, err)
	}

	// Verify end-to-end on-card ECDSA P-384 signing via pivtest.Card
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	card.GenerateKey(piv.SlotSignature, piv.ECCP384)

	signer, err := NewPIVSignerFromTransport(ctx, card, piv.SlotSignature, []byte("123456"))
	if err != nil {
		t.Fatalf("NewPIVSignerFromTransport: %v", err)
	}
	t.Cleanup(func() { _ = signer.Close() })

	digest := sha256.Sum256([]byte("test-ca-tbs-certificate"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("PIVSigner.Sign: %v", err)
	}
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PublicKey, got %T", signer.Public())
	}
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Fatal("ECDSA signature verification failed")
	}
}
