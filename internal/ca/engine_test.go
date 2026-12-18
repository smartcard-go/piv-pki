package ca_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"image"
	"image/color"
	"image/png"
	"testing"

	"github.com/smartcard-go/piv"
	"golang.org/x/crypto/ocsp"

	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
)

func TestEngineFullLifecycle(t *testing.T) {
	origIter := pkcs8.Iterations
	pkcs8.Iterations = 1000
	t.Cleanup(func() { pkcs8.Iterations = origIter })

	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	eng, err := ca.New(ctx, sqldb)
	if err != nil {
		t.Fatalf("ca.New: %v", err)
	}
	t.Cleanup(eng.Close)

	if eng.IsInitialized() || eng.IsUnlocked() {
		t.Fatal("expected uninitialized and locked")
	}

	// 1. Init online PKI.
	cfg, auths, csr, err := eng.InitPKI(ctx, &ca.InitParams{
		Profile:      "piv-i",
		Organization: "Test Homelab",
		Country:      "SE",
		BaseURL:      "http://pki.test:8080",
		Passphrase:   "super-secret-passphrase",
		Actor:        "test",
	})
	if err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if csr != "" || len(auths) != 4 || cfg.Organization != "Test Homelab" {
		t.Fatalf("unexpected InitPKI result: auths=%d csr=%q org=%q", len(auths), csr, cfg.Organization)
	}
	if !eng.IsInitialized() || !eng.IsUnlocked() {
		t.Fatal("expected initialized and unlocked")
	}

	// 2. Re-open and unlock.
	eng2, err := ca.New(ctx, sqldb)
	if err != nil {
		t.Fatalf("reopen ca.New: %v", err)
	}
	t.Cleanup(eng2.Close)
	if !eng2.IsInitialized() || eng2.IsUnlocked() {
		t.Fatal("expected initialized and locked after reopen")
	}
	if err := eng2.Unlock(ctx, "wrong-passphrase"); err == nil {
		t.Fatal("expected wrong passphrase to fail")
	}
	if err := eng2.Unlock(ctx, "super-secret-passphrase"); err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	// 3. Create cardholder + portrait + card + enrollment token.
	holder, err := eng2.CreateCardholder(ctx, &sqlcgen.InsertCardholderParams{
		Name:  "Alice Example",
		Email: "alice@example.com",
		Upn:   "alice@example.com",
	}, "test")
	if err != nil {
		t.Fatalf("CreateCardholder: %v", err)
	}

	var imgBuf bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, 120, 150))
	for y := range 150 {
		for x := range 120 {
			img.Set(x, y, color.RGBA{R: 80, G: 120, B: 180, A: 255})
		}
	}
	if err := png.Encode(&imgBuf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	if err := eng2.SetFacialImage(ctx, holder.ID, imgBuf.Bytes(), "image/png", "test"); err != nil {
		t.Fatalf("SetFacialImage: %v", err)
	}

	card, err := eng2.CreateCard(ctx, holder.ID, "Primary", 365, 3052, "test")
	if err != nil {
		t.Fatalf("CreateCard: %v", err)
	}

	_, secret, err := eng2.CreateEnrollmentToken(ctx, ca.CreateEnrollmentTokenParams{
		CardUUID:      card.CardUuid,
		Slots:         []string{"9a", "9c", "9d", "9e"},
		Escrow9D:      true,
		IssueCVC:      true,
		IncludeFacial: true,
		TTLMinutes:    15,
		Actor:         "test",
	})
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}

	plan, err := eng2.GetEnrollment(ctx, secret)
	if err != nil {
		t.Fatalf("GetEnrollment: %v", err)
	}
	if len(plan.Slots) != 4 {
		t.Fatalf("expected 4 slots, got %d", len(plan.Slots))
	}

	// 4. Generate keys for 9a, 9c, 9e + SM key (9d is escrowed by server).
	inputs := make([]ca.SlotKeyInput, 0, 3)
	for _, s := range []string{"9a", "9c", "9e"} {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		spki, err := x509.MarshalPKIXPublicKey(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, ca.SlotKeyInput{Slot: s, SPKIDER: spki})
	}
	smKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	smSPKI, err := x509.MarshalPKIXPublicKey(smKey.Public())
	if err != nil {
		t.Fatal(err)
	}

	art, err := eng2.SubmitPublicKeys(ctx, secret, inputs, smSPKI, 3052)
	if err != nil {
		t.Fatalf("SubmitPublicKeys: %v", err)
	}
	if _, err := eng2.SubmitPublicKeys(ctx, secret, inputs, smSPKI, 3052); err == nil {
		t.Fatal("expected replayed SubmitPublicKeys to be rejected")
	}
	if len(art.Slots) != 4 || len(art.CHUIDDER) == 0 || len(art.CCCDER) == 0 || len(art.FacialImageDER) == 0 || len(art.CVCDER) == 0 {
		t.Fatalf("missing expected artifacts: slots=%d chuid=%d ccc=%d face=%d cvc=%d",
			len(art.Slots), len(art.CHUIDDER), len(art.CCCDER), len(art.FacialImageDER), len(art.CVCDER))
	}

	var cert9A *x509.Certificate
	for _, sl := range art.Slots {
		if sl.Slot == "9d" && len(sl.PrivateKeyPKCS8DER) == 0 {
			t.Fatal("expected escrowed 9d private key")
		}
		if sl.Slot == "9a" {
			cert9A, err = x509.ParseCertificate(sl.CertDER)
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	// 5. Complete enrollment -> SecurityObject.
	soDER, activeCard, err := eng2.CompleteEnrollment(ctx, secret, map[uint32][]byte{
		uint32(piv.ObjectCapability):         art.CCCDER,
		uint32(piv.ObjectCHUID):              art.CHUIDDER,
		uint32(piv.ObjectPrintedInformation): art.PrintedInfoDER,
		uint32(piv.ObjectFacialImage):        art.FacialImageDER,
	})
	if err != nil {
		t.Fatalf("CompleteEnrollment: %v", err)
	}
	if len(soDER) == 0 || activeCard.Status != "active" {
		t.Fatalf("expected active card with SecurityObject, got status=%s so=%d", activeCard.Status, len(soDER))
	}

	// Token must now be consumed.
	if _, err := eng2.GetEnrollment(ctx, secret); err == nil {
		t.Fatal("expected consumed token to be rejected")
	}

	// 6. Recover escrowed 9D key.
	escrowed, err := eng2.Queries().ListEscrowedKeys(ctx)
	if err != nil || len(escrowed) != 1 {
		t.Fatalf("expected 1 escrowed key, got %d (%v)", len(escrowed), err)
	}
	_, recCert, recPriv, err := eng2.RecoverKey(ctx, escrowed[0].ID, "", "test")
	if err != nil || len(recCert) == 0 || len(recPriv) == 0 {
		t.Fatalf("RecoverKey: %v", err)
	}

	// 7. OCSP Good -> Revoke -> OCSP Revoked + Delta CRL.
	issPEM, _, _, err := eng2.ExportBundle(ctx, "issuing", "pem")
	if err != nil {
		t.Fatal(err)
	}
	ib, _ := pem.Decode(issPEM)
	issCert, err := x509.ParseCertificate(ib.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ocspReq, err := ocsp.CreateRequest(cert9A, issCert, &ocsp.RequestOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	respDER, err := eng2.AnswerOCSP(ctx, ocspReq)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ocsp.ParseResponse(respDER, issCert)
	if err != nil || resp.Status != ocsp.Good {
		t.Fatalf("expected OCSP Good, got status=%v err=%v", resp, err)
	}

	if _, err := eng2.RevokeCertificate(ctx, art.Slots[0].Serial, 1, "test"); err != nil {
		t.Fatalf("RevokeCertificate: %v", err)
	}
	respDER2, err := eng2.AnswerOCSP(ctx, ocspReq)
	if err != nil {
		t.Fatal(err)
	}
	resp2, err := ocsp.ParseResponse(respDER2, issCert)
	if err != nil || resp2.Status != ocsp.Revoked {
		t.Fatalf("expected OCSP Revoked, got status=%v err=%v", resp2, err)
	}
	if _, err := eng2.LatestCRL(ctx, "issuing", true); err != nil {
		t.Fatalf("expected delta CRL after revocation: %v", err)
	}

	// 8. IssueCSR (tls-server).
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "app.home.arpa"},
		DNSNames: []string{"app.home.arpa"},
	}, tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	tlsRec, err := eng2.IssueCSR(ctx, csrPEM, "tls-server", 90, "test")
	if err != nil || tlsRec.Kind != "tls-server" {
		t.Fatalf("IssueCSR: %v", err)
	}
}
