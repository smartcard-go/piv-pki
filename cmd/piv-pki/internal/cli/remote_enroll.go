package cli

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/spf13/cobra"

	pki "github.com/smartcard-go/piv-pki"
	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/gen/go/pivpki/v1/pivpkiv1connect"
	"github.com/smartcard-go/piv-pki/internal/num"
)

func (a *App) runRemoteEnroll(ctx context.Context, cmd *cobra.Command, token string, maxObjSize int, adminAlgStr, outEscrow string) error {
	cc, err := a.rpcClient(false)
	if err != nil {
		return err
	}
	ec := pivpkiv1connect.NewEnrollmentServiceClient(cc)
	plan, err := ec.GetEnrollment(ctx, &v1.EnrollmentTokenRequest{Token: token})
	if err != nil {
		return fmt.Errorf("fetch enrollment plan: %w", err)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Enrolling card %s for %s (slots: %s)\n",
		plan.GetCard().GetCardUuid(), plan.GetCardholder().GetName(), strings.Join(plan.GetSlots(), ", "))

	adminHex, err := a.secret("PIV_ADMIN_KEY", "PIV Administration Key (hex): ")
	if err != nil {
		return err
	}
	defer clear(adminHex)
	adminKey, err := hex.DecodeString(strings.TrimSpace(string(adminHex)))
	if err != nil {
		return clierr.Usage("PIV_ADMIN_KEY must be hex: %v", err)
	}
	defer clear(adminKey)

	var adminAlg piv.Algorithm
	if adminAlgStr != "" {
		var ok bool
		adminAlg, ok = administrationAlgorithms[strings.ToLower(adminAlgStr)]
		if !ok {
			return clierr.Usage("unknown --admin-algorithm %q", adminAlgStr)
		}
	}

	pinSrc, cleanupPIN := a.pinSource()
	defer cleanupPIN()

	keyAlg := pki.PIVAlgorithm(plan.GetKeyAlgorithm())
	if maxObjSize <= 0 {
		maxObjSize = int(plan.GetMaxObjectSize())
	}

	return a.withCard(ctx, func(reader pcsc.Reader, card *piv.Card) error {
		stdout, stderr := cmd.OutOrStdout(), cmd.ErrOrStderr()
		_, _ = fmt.Fprintf(stdout, "Using reader: %s\n", reader)
		if err := authenticateAdmin(ctx, card, adminKey, adminAlg); err != nil {
			return fmt.Errorf("authenticate admin: %w", err)
		}

		pubKeys, smSPKI, err := generateCardKeys(ctx, card, plan, keyAlg, stdout, stderr)
		if err != nil {
			return err
		}

		art, err := ec.SubmitPublicKeys(ctx, &v1.SubmitPublicKeysRequest{
			Token:         token,
			Keys:          pubKeys,
			SmSpkiDer:     smSPKI,
			MaxObjectSize: num.ClampNonNegInt32(maxObjSize),
		})
		if err != nil {
			return fmt.Errorf("submit public keys: %w", err)
		}

		if err := writeIssuedSlots(ctx, card, art.GetSlots(), outEscrow, stdout, stderr); err != nil {
			return err
		}
		writtenTags, err := writeCardObjects(ctx, card, art, stdout, stderr)
		if err != nil {
			return err
		}
		return finalizeSecurityObject(ctx, card, ec, token, pinSrc, writtenTags, stdout)
	})
}

func generateCardKeys(ctx context.Context, card *piv.Card, plan *v1.EnrollmentPlan, keyAlg piv.Algorithm, stdout, stderr io.Writer) ([]*v1.SlotPublicKey, []byte, error) {
	var pubKeys []*v1.SlotPublicKey
	for _, slotName := range plan.GetSlots() {
		sl, err := pki.ParseSlot(slotName)
		if err != nil {
			return nil, nil, clierr.Usage("%v", err)
		}
		if sl == piv.SlotKeyManagement && plan.GetEscrow_9D() {
			_, _ = fmt.Fprintf(stdout, "  slot %s: will be generated & escrowed by CA\n", slotName)
			continue
		}
		k, err := card.GenerateKey(ctx, sl, keyAlg)
		if err != nil {
			return nil, nil, fmt.Errorf("generate key in slot %s: %w", slotName, err)
		}
		spki, err := x509.MarshalPKIXPublicKey(k.Public())
		if err != nil {
			return nil, nil, err
		}
		pubKeys = append(pubKeys, &v1.SlotPublicKey{Slot: slotName, SpkiDer: spki})
		_, _ = fmt.Fprintf(stdout, "  slot %s: generated %s key\n", slotName, plan.GetKeyAlgorithm())
	}

	var smSPKI []byte
	if plan.GetIssueCvc() {
		smPub, err := card.GenerateSecureMessagingKey(ctx, piv.ECCP256)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "warning: generate SM key failed (skipping CVC): %v\n", err)
		} else if der, err := x509.MarshalPKIXPublicKey(smPub); err == nil {
			smSPKI = der
		}
	}
	return pubKeys, smSPKI, nil
}

func writeIssuedSlots(ctx context.Context, card *piv.Card, slots []*v1.IssuedSlot, outEscrow string, stdout, stderr io.Writer) error {
	for _, slArt := range slots {
		sl, err := pki.ParseSlot(slArt.GetSlot())
		if err != nil {
			return clierr.Usage("%v", err)
		}
		cert, err := x509.ParseCertificate(slArt.GetCertDer())
		if err != nil {
			return err
		}
		if err := handleEscrowedKey(slArt, outEscrow, stdout, stderr); err != nil {
			return err
		}
		if err := card.PutCertificate(ctx, sl, cert); err != nil {
			return fmt.Errorf("write cert to slot %s: %w", slArt.GetSlot(), err)
		}
		_, _ = fmt.Fprintf(stdout, "  slot %s: wrote certificate (serial %s)\n", slArt.GetSlot(), slArt.GetSerial())
	}
	return nil
}

func handleEscrowedKey(slArt *v1.IssuedSlot, outEscrow string, stdout, stderr io.Writer) error {
	if len(slArt.GetPrivateKeyPkcs8Der()) == 0 {
		return nil
	}
	if outEscrow == "" {
		_, _ = fmt.Fprintf(stderr, "note: slot %s was escrowed on the server; recover later with `piv-pki recover` (standard SP 800-73-5 omits private-key import)\n", slArt.GetSlot())
		return nil
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: slArt.GetPrivateKeyPkcs8Der()})
	defer clear(p)
	if err := os.WriteFile(outEscrow, p, 0o600); err != nil {
		return fmt.Errorf("write escrowed key: %w", err)
	}
	_, _ = fmt.Fprintf(stdout, "  slot %s: wrote escrowed PKCS#8 key to %s (import via vendor tool)\n", slArt.GetSlot(), outEscrow)
	return nil
}

func writeCardObjects(ctx context.Context, card *piv.Card, art *v1.IssuedArtifacts, stdout, stderr io.Writer) ([]tlv.Tag, error) {
	items := []struct {
		tag   tlv.Tag
		data  []byte
		label string
	}{
		{piv.ObjectCapability, art.GetCccDer(), "CCC"},
		{piv.ObjectCHUID, art.GetChuidDer(), "CHUID"},
		{piv.ObjectPrintedInformation, art.GetPrintedInfoDer(), "PrintedInformation"},
		{piv.ObjectFacialImage, art.GetFacialImageDer(), "FacialImage"},
		{piv.ObjectFingerprints, art.GetFingerprintsDer(), "Fingerprints"},
	}
	var writtenTags []tlv.Tag
	for _, it := range items {
		if len(it.data) == 0 {
			continue
		}
		if err := card.PutObject(ctx, it.tag, it.data); err != nil {
			return nil, fmt.Errorf("write %s (%X): %w", it.label, uint32(it.tag), err)
		}
		writtenTags = append(writtenTags, it.tag)
		_, _ = fmt.Fprintf(stdout, "  object %s: written (%d bytes)\n", it.label, len(it.data))
	}
	if len(art.GetDiscoveryDer()) > 0 {
		if err := card.PutObject(ctx, piv.ObjectDiscovery, art.GetDiscoveryDer()); err != nil && !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
			_, _ = fmt.Fprintf(stderr, "warning: write Discovery object: %v\n", err)
		}
	}
	if len(art.GetCvcDer()) > 0 {
		if cvcTag, ok := piv.SlotSecureMessaging.CertificateObject(); ok {
			if err := card.PutObject(ctx, cvcTag, art.GetCvcDer()); err != nil {
				_, _ = fmt.Fprintf(stderr, "warning: write CVC: %v\n", err)
			} else {
				_, _ = fmt.Fprintf(stdout, "  object CVC: written (%d bytes)\n", len(art.GetCvcDer()))
			}
		}
	}
	return writtenTags, nil
}

func finalizeSecurityObject(
	ctx context.Context,
	card *piv.Card,
	ec pivpkiv1connect.EnrollmentServiceClient,
	token string,
	pinSrc func(piv.Reference) ([]byte, error),
	writtenTags []tlv.Tag,
	stdout io.Writer,
) error {
	ref, err := card.PrimaryPIN(ctx)
	if err != nil {
		return err
	}
	pin, err := pinSrc(ref)
	if err != nil {
		return err
	}
	err = card.VerifyPIN(ctx, ref, pin)
	clear(pin)
	if err != nil {
		return fmt.Errorf("verify PIN: %w", err)
	}

	digests := make([]*v1.ObjectDigest, 0, len(writtenTags)+1)
	for _, tag := range writtenTags {
		val, err := card.Object(ctx, tag)
		if err != nil {
			return fmt.Errorf("read back object %X: %w", uint32(tag), err)
		}
		digests = append(digests, &v1.ObjectDigest{Tag: uint32(tag), Data: val})
	}
	if disc, err := card.Object(ctx, piv.ObjectDiscovery); err == nil {
		digests = append(digests, &v1.ObjectDigest{Tag: uint32(piv.ObjectDiscovery), Data: disc})
	}

	done, err := ec.CompleteEnrollment(ctx, &v1.CompleteEnrollmentRequest{
		Token:   token,
		Objects: digests,
	})
	if err != nil {
		return fmt.Errorf("complete enrollment: %w", err)
	}
	if err := card.PutObject(ctx, piv.ObjectSecurityObject, done.GetSecurityObjectDer()); err != nil {
		return fmt.Errorf("write SecurityObject: %w", err)
	}
	_, _ = fmt.Fprintf(stdout, "Enrollment complete! Card %s is now active.\n", done.GetCard().GetCardUuid())
	return nil
}
