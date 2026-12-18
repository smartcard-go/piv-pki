package cli

import (
	"testing"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

func TestUpdateKeyHistory(t *testing.T) {
	ctx := t.Context()
	mock := pivtest.NewCard()
	card, err := piv.Select(ctx, mock)
	if err != nil {
		t.Fatalf("piv.Select: %v", err)
	}
	if err := card.AuthenticateAdministrator(ctx, piv.AES128, pivtest.DefaultAdministrationKey); err != nil {
		t.Fatalf("AuthenticateAdministrator: %v", err)
	}

	// Non-retired slot should be a no-op.
	n, err := updateKeyHistory(ctx, card, piv.SlotKeyManagement)
	if err != nil || n != 0 {
		t.Fatalf("non-retired slot: got n=%d err=%v, want 0 nil", n, err)
	}

	// Installing into slot 0x82 sets OnCardCerts=1.
	n, err = updateKeyHistory(ctx, card, 0x82)
	if err != nil || n != 1 {
		t.Fatalf("slot 0x82: got n=%d err=%v, want 1 nil", n, err)
	}
	kh, err := card.Get[piv.KeyHistory](ctx)
	if err != nil || kh.OnCardCerts != 1 {
		t.Fatalf("read back 0x82: kh=%+v err=%v", kh, err)
	}

	// Installing into slot 0x84 raises OnCardCerts to 3.
	n, err = updateKeyHistory(ctx, card, 0x84)
	if err != nil || n != 3 {
		t.Fatalf("slot 0x84: got n=%d err=%v, want 3 nil", n, err)
	}

	// Installing into an earlier slot (0x83) must not decrease OnCardCerts.
	n, err = updateKeyHistory(ctx, card, 0x83)
	if err != nil || n != 3 {
		t.Fatalf("slot 0x83: got n=%d err=%v, want 3 nil", n, err)
	}
}
