package pki

import (
	"errors"
	"strings"
	"testing"
	"uuid"

	"github.com/smartcard-go/piv"
)

// status is the status of the check named name, or 0.
func status(v *Verification, name string) CheckStatus {
	for _, c := range v.Checks {
		if c.Name == name {
			return c.Status
		}
	}
	return 0
}

func failures(v *Verification) []string {
	var out []string
	for _, c := range v.Checks {
		if c.Status == CheckFail {
			out = append(out, c.Name+": "+c.Detail)
		}
	}
	return out
}

func TestVerify(t *testing.T) {
	e := enroll(t, newPKI(t, ProfilePIV), portrait(300, 400))
	v, err := e.pki.Verify(t.Context(), e.card, pin)
	if err != nil {
		t.Fatal(err)
	}
	if v.Failed() || v.CardUUID != e.holder.CardUUID.String() {
		t.Errorf("an enrolled card fails: %q", failures(v))
	}
	for _, name := range []string{
		"chuid signature", "9A chain", "9A status", "9A profile", "9C profile", "9D profile", "9E profile",
		"9E PKI-CAK", "9A PKI-AUTH", "security object", "facial image", "fingerprints", "printed information",
	} {
		if got := status(v, name); got != CheckPass {
			t.Errorf("%s: %v", name, got)
		}
	}

	// Without the PIN, what it guards is skipped, and nothing fails.
	v, err = e.pki.Verify(t.Context(), e.card, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v.Failed() || status(v, "security object") != CheckSkip || status(v, "9E PKI-CAK") != CheckPass {
		t.Errorf("without the PIN: %+v", v.Checks)
	}
}

func TestVerifyRevoked(t *testing.T) {
	e := enroll(t, newPKI(t, ProfilePIV), portrait(300, 400))
	if _, err := e.pki.RevokeCard(e.holder.CardUUID.String(), ReasonKeyCompromise); err != nil {
		t.Fatal(err)
	}
	v, err := e.pki.Verify(t.Context(), e.card, pin)
	if err != nil {
		t.Fatal(err)
	}
	if status(v, "9A status") != CheckFail || status(v, "9E status") != CheckFail {
		t.Errorf("a revoked card: %+v", v.Checks)
	}
}

// A card another PKI issued is none of this one's.
func TestVerifyAnotherPKI(t *testing.T) {
	e := enroll(t, newPKI(t, ProfilePIV), portrait(300, 400))
	other := newPKI(t, ProfilePIV)
	v, err := other.Verify(t.Context(), e.card, pin)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"chuid signature", "9A chain", "9A issuance", "9E PKI-CAK"} {
		if status(v, name) != CheckFail {
			t.Errorf("%s: %v", name, status(v, name))
		}
	}
}

// A certificate that names another card than the CHUID does fails its
// profile.
func TestCheckProfile(t *testing.T) {
	e := enroll(t, newPKI(t, ProfilePIV), portrait(300, 400))
	chuid, err := e.card.CHUID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if errs := e.pki.config.checkProfile(piv.SlotAuthentication, e.out.Certificates[piv.SlotAuthentication], chuid); len(errs) != 0 {
		t.Fatalf("the card's own: %v", errs)
	}
	chuid.CardUUID = uuid.NewV4()
	chuid.FASCN[3] ^= 0xFF
	joined := errors.Join(e.pki.config.checkProfile(piv.SlotAuthentication, e.out.Certificates[piv.SlotAuthentication], chuid)...)
	if joined == nil || !strings.Contains(joined.Error(), "FASC-N") || !strings.Contains(joined.Error(), "Card UUID") {
		t.Errorf("another card's: %s", joined)
	}
}
