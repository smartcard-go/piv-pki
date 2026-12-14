package pki

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/smartcard-go/jpeg2000"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

const testPIN = "123456"

func pin(piv.Reference) ([]byte, error) { return []byte(testPIN), nil }

// portrait is a photograph's worth of a face: a lit background, a face, eyes
// and a mouth, and the grain of a camera, w by h pixels.
func portrait(w, h int) image.Image {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	rng := rand.New(rand.NewPCG(1, 2))
	cx, cy := float64(w)/2, float64(h)*0.45
	rx, ry := float64(w)*0.3, float64(h)*0.33
	for y := range h {
		for x := range w {
			// A background lit from the left.
			r, g, b := 70+100*float64(w-x)/float64(w), 90+80*float64(h-y)/float64(h), 140.0
			dx, dy := (float64(x)-cx)/rx, (float64(y)-cy)/ry
			if d := dx*dx + dy*dy; d < 1 {
				shade := 1 - 0.35*d - 0.15*dx // the face, lit from the left too
				r, g, b = 225*shade, 180*shade, 150*shade
				for _, eye := range []float64{-0.35, 0.35} {
					if ex, ey := dx-eye, dy+0.15; ex*ex+ey*ey < 0.012 {
						r, g, b = 40, 30, 25
					}
				}
				if mx, my := dx/0.35, (dy-0.45)/0.08; mx*mx+my*my < 1 {
					r, g, b = 160, 70, 70
				}
			}
			grain := rng.NormFloat64() * 4
			img.Set(x, y, color.RGBA{clamp(r + grain), clamp(g + grain), clamp(b + grain), 0xFF})
		}
	}
	return img
}

func clamp(v float64) uint8 { return uint8(math.Max(0, math.Min(255, v))) }

// cardholderFile is A. Person's, an employee of a federal agency.
func cardholderFile() *CardholderFile {
	f := &CardholderFile{Name: "A. Person", Email: "a.person@example.com", UPN: "aperson@example.com"}
	f.FASCN.CredentialNumber = "001234"
	f.FASCN.PersonIdentifier = "0000098765"
	f.FASCN.OrgCategory = "1"
	f.FASCN.OrgIdentifier = "1234"
	f.FASCN.Association = "1"
	f.Printed.EmployeeAffiliation = ""
	return f
}

type enrolledCard struct {
	pki     *PKI
	sim     *pivtest.Card
	card    *piv.Card
	out     *Enrolled
	verify  x509.VerifyOptions
	holder  *Cardholder
	created time.Time
}

// enroll enrolls a new card, with a portrait of photo and synthetic
// fingerprints, in p.
func enroll(t *testing.T, p *PKI, photo image.Image) *enrolledCard {
	t.Helper()
	sim := pivtest.NewCard()
	card, err := piv.Select(t.Context(), sim)
	if err != nil {
		t.Fatal(err)
	}
	f := cardholderFile()
	if p.config.Profile == ProfilePIVI {
		f.FASCN.CredentialNumber = "" // a PIV-I card's is nines
	}
	h, err := p.config.NewCardholder(f, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fp, err := SyntheticFingerprints()
	if err != nil {
		t.Fatal(err)
	}
	out, err := p.Enroll(t.Context(), card, &Enrollment{
		Cardholder:        h,
		FacialImage:       photo,
		Fingerprints:      fp,
		AdministrationKey: pivtest.DefaultAdministrationKey,
		PIN:               pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	e := &enrolledCard{pki: p, sim: sim, card: card, out: out, holder: h, created: time.Now()}
	root := authority(t, p, DefaultNames(time.Now()).Root)
	issuing := authority(t, p, p.config.IssuingCA)
	e.verify = x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	e.verify.Roots.AddCert(root.Certificate)
	e.verify.Intermediates.AddCert(issuing.Certificate)
	return e
}

func TestEnroll(t *testing.T) {
	e := enroll(t, newPKI(t, ProfilePIV), portrait(800, 1000))
	ctx := t.Context()

	// The keys: each certified, on the card, by a key the card holds.
	for _, slot := range enrolledSlots {
		cert, err := e.card.Certificate(ctx, slot)
		if err != nil {
			t.Fatalf("%v: %v", slot, err)
		}
		if !cert.Equal(e.out.Certificates[slot]) {
			t.Errorf("%v holds another certificate than was issued", slot)
		}
	}
	if _, _, err := e.card.Authenticate(ctx, piv.SlotCardAuthentication, e.verify); err != nil {
		t.Errorf("PKI-CAK: %v", err)
	}
	e.card.SetPINPrompt(func(_ context.Context, ref piv.Reference) ([]byte, error) { return pin(ref) })
	if _, _, err := e.card.Authenticate(ctx, piv.SlotAuthentication, e.verify); err != nil {
		t.Errorf("PKI-AUTH: %v", err)
	}

	chuid := checkCHUID(t, e)

	// The PIN, unchanged, releases what it guards.
	if err := e.card.VerifyPIN(ctx, piv.ApplicationPIN, []byte(testPIN)); err != nil {
		t.Fatalf("the PIN: %v", err)
	}
	covered, err := e.card.VerifySecurityObject(ctx, e.verify)
	if err != nil {
		t.Fatalf("the Security Object: %v", err)
	}
	for _, tag := range []tlv.Tag{piv.ObjectCapability, piv.ObjectCHUID, piv.ObjectPrintedInformation, piv.ObjectFacialImage, piv.ObjectFingerprints, piv.ObjectDiscovery} {
		if !slices.Contains(covered, tag) {
			t.Errorf("the Security Object does not cover %X", uint32(tag))
		}
	}

	checkFacialImage(t, e, chuid)

	checkObjects(t, e, chuid)

	// The record: the card's four certificates, under its Card UUID.
	rs, err := e.pki.Records()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for i := range rs {
		if rs[i].CardUUID == e.holder.CardUUID.String() {
			n++
		}
	}
	if n != 4 {
		t.Errorf("%d certificates recorded for the card, not 4", n)
	}
	if len(e.out.Warnings) != 0 {
		t.Errorf("warnings: %q", e.out.Warnings)
	}
}

// checkCHUID checks the CHUID: signed by the content signing key, naming
// the card.
func checkCHUID(t *testing.T, e *enrolledCard) *piv.CHUID {
	t.Helper()
	ctx := t.Context()
	chuid, err := e.card.CHUID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	signer, _, err := chuid.VerifySignature(e.verify)
	if err != nil {
		t.Fatalf("the CHUID's signature: %v", err)
	}
	if signer.Subject.CommonName != e.pki.config.ContentSigning {
		t.Errorf("the CHUID is signed by %v", signer.Subject)
	}
	want, _ := e.holder.FASCN.MarshalBinary()
	if !bytes.Equal(chuid.FASCN, want) || chuid.CardUUID != e.holder.CardUUID || chuid.CardholderUUID != e.holder.CardholderUUID || !chuid.Expiry.Equal(e.holder.Expiry) {
		t.Errorf("the CHUID names %x, %v, %v, %v", chuid.FASCN, chuid.CardUUID, chuid.CardholderUUID, chuid.Expiry)
	}

	return chuid
}

// checkObjects checks the Printed Information and the fingerprints.
func checkObjects(t *testing.T, e *enrolledCard, chuid *piv.CHUID) {
	t.Helper()
	ctx := t.Context()
	printed, err := e.card.Get[piv.PrintedInformation](ctx)
	if err != nil {
		t.Fatal(err)
	}
	if printed.Name != "A. Person" || printed.EmployeeAffiliation != "Employee" || !printed.Expiry.Equal(e.holder.Expiry) || printed.AgencyCardSerialNumber != "001234" {
		t.Errorf("the Printed Information: %+v", printed)
	}
	fp, err := e.card.Get[piv.Fingerprints](ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fp.VerifySignature(*chuid, e.verify); err != nil {
		t.Errorf("the fingerprints' signature: %v", err)
	}
}

// checkFacialImage checks the facial image: signed, the portrait scaled to
// 480 by 600, as JPEG 2000 within the container.
func checkFacialImage(t *testing.T, e *enrolledCard, chuid *piv.CHUID) {
	t.Helper()
	face, err := e.card.Get[piv.FacialImage](t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := face.VerifySignature(*chuid, e.verify); err != nil {
		t.Errorf("the facial image's signature: %v", err)
	}
	v, err := face.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if len(v) > facialImageMax || len(v) != e.out.FacialImage.Bytes {
		t.Errorf("the facial image takes %d bytes, reported %d, of %d", len(v), e.out.FacialImage.Bytes, facialImageMax)
	}
	rec, err := face.CBEFF()
	if err != nil {
		t.Fatal(err)
	}
	if rec.Header.Type != 0x000002 || rec.Header.Creator != biometricCreator || !rec.Header.ValidUntil.Equal(e.holder.Expiry) {
		t.Errorf("the CBEFF header: %+v", rec.Header)
	}
	facial, err := rec.Facial()
	if err != nil {
		t.Fatal(err)
	}
	fi := facial.Images[0]
	if fi.Width != 480 || fi.Height != 600 || fi.ImageType != imageTypeFullFrontal || fi.DataType != 1 {
		t.Errorf("the facial image is %dx%d, type %d, data type %d", fi.Width, fi.Height, fi.ImageType, fi.DataType)
	}
	img, err := jpeg2000.Decode(bytes.NewReader(fi.Image))
	if err != nil {
		t.Fatal(err)
	}
	if b := img.Bounds(); b.Dx() != 480 || b.Dy() != 600 {
		t.Errorf("the image decodes to %v", b)
	}
	if q := e.out.FacialImage.Quality; q < 20 {
		t.Errorf("the portrait fit only at quality %d", q)
	}
}

// PIV-I: the FASC-N's nines, and a card authentication certificate naming
// the Card UUID.
func TestEnrollPIVI(t *testing.T) {
	e := enroll(t, newPKI(t, ProfilePIVI), portrait(300, 400))
	if e.holder.FASCN.AgencyCode != piviAgencyCode || e.holder.FASCN.CredentialNumber != piviCredentialNumber {
		t.Errorf("the FASC-N: %+v", e.holder.FASCN)
	}
	if got := e.out.Certificates[piv.SlotCardAuthentication].Subject.SerialNumber; got != e.holder.CardUUID.String() {
		t.Errorf("9E names %q", got)
	}
	if _, _, err := e.card.Authenticate(t.Context(), piv.SlotCardAuthentication, e.verify); err != nil {
		t.Errorf("PKI-CAK: %v", err)
	}
}

// An RSA Key Management Key proves itself by decrypting a challenge.
func TestEnrollRSA(t *testing.T) {
	c := testConfig(ProfilePIV)
	c.Algorithms.Card = RSA2048
	p, err := Init(t.TempDir(), &c, DefaultNames(time.Now()), passphrase)
	if err != nil {
		t.Fatal(err)
	}
	e := enroll(t, p, portrait(300, 400))
	if _, ok := e.out.Certificates[piv.SlotKeyManagement].PublicKey.(*rsa.PublicKey); !ok {
		t.Error("the Key Management Key is not RSA")
	}
	if got := e.out.Certificates[piv.SlotKeyManagement].KeyUsage; got != x509.KeyUsageKeyEncipherment {
		t.Errorf("the Key Management Key's usage: %v", got)
	}
}

func TestEnrollRefuses(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	h, err := p.config.NewCardholder(cardholderFile(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	card, err := piv.Select(t.Context(), pivtest.NewCard())
	if err != nil {
		t.Fatal(err)
	}
	wrong := bytes.Repeat([]byte{1}, 24)
	if _, err := p.Enroll(t.Context(), card, &Enrollment{Cardholder: h, AdministrationKey: wrong, PIN: pin}); err == nil {
		t.Error("enrolled with a wrong Administration Key")
	}

	// A card that would outlive the issuing CA.
	c := testConfig(ProfilePIV)
	c.Validity.IssuingCA = 365
	short, err := Init(t.TempDir(), &c, DefaultNames(time.Now()), passphrase)
	if err != nil {
		t.Fatal(err)
	}
	h, err = short.config.NewCardholder(cardholderFile(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := short.Enroll(t.Context(), card, &Enrollment{Cardholder: h, AdministrationKey: pivtest.DefaultAdministrationKey, PIN: pin}); err == nil {
		t.Error("enrolled a card that outlives its issuing CA")
	}
}

func TestNewCardholder(t *testing.T) {
	pivc := testConfig(ProfilePIV)
	f := cardholderFile()
	f.FASCN.CredentialNumber = ""
	if _, err := pivc.NewCardholder(f, time.Now()); err == nil {
		t.Error("a PIV card with no credential number")
	}
	f = cardholderFile()
	f.Expiry = time.Now().AddDate(7, 0, 0).Format(time.DateOnly)
	if _, err := pivc.NewCardholder(f, time.Now()); err == nil {
		t.Error("a card of seven years")
	}
	pivi := testConfig(ProfilePIVI)
	f = cardholderFile()
	if _, err := pivi.NewCardholder(f, time.Now()); err == nil {
		t.Error("a PIV-I card with a credential number of its own")
	}
	f.FASCN.CredentialNumber = ""
	h, err := pivi.NewCardholder(f, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if h.FASCN.CredentialNumber != piviCredentialNumber || h.CardholderUUID == h.CardUUID {
		t.Errorf("a PIV-I cardholder: %+v", h)
	}
}

func TestFit(t *testing.T) {
	for _, tc := range []struct{ w, h, wantW, wantH int }{
		{800, 1000, 480, 600},
		{1000, 1000, 480, 480},
		{300, 400, 300, 400}, // never scaled up
		{960, 1280, 480, 640},
	} {
		got := fit(image.NewRGBA(image.Rect(0, 0, tc.w, tc.h)), facialMaxWidth, facialMaxHeight).Bounds()
		if got.Dx() != tc.wantW || got.Dy() != tc.wantH {
			t.Errorf("%dx%d fits as %v, not %dx%d", tc.w, tc.h, got, tc.wantW, tc.wantH)
		}
	}
}

// testCard is a pivtest card as a reader passes it commands: one that fails
// the PUT DATA of the object failOnce once, as a card pulled out does, and
// notes the sizes of the objects it refuses for want of memory, where
// pivtest's SetObjectCapacity has it hold less than SP 800-73-5's containers.
type testCard struct {
	*pivtest.Card

	failOnce tlv.Tag
	refused  []int // the sizes refused for want of memory
	chained  [][]byte
}

// smallCard is a card that holds at most capacity bytes of an object, as a
// YubiKey holds 3,052.
func smallCard(capacity int) *testCard {
	sim := pivtest.NewCard()
	sim.SetObjectCapacity(capacity)
	return &testCard{Card: sim}
}

func (c *testCard) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	cmd, err := iso7816.ParseCommand(command)
	if err != nil || cmd.INS != 0xDB { // not PUT DATA
		return c.Card.Transmit(ctx, command)
	}
	if cmd.CLA&0x10 != 0 { // more of the command follows: held until it all has
		c.chained = append(c.chained, bytes.Clone(command))
		return []byte{0x90, 0x00}, nil
	}
	parts := append(c.chained, command)
	c.chained = nil
	var data []byte
	for _, p := range parts {
		pc, err := iso7816.ParseCommand(p)
		if err != nil {
			return nil, err
		}
		data = append(data, pc.Data...)
	}
	size := 0
	if tag, rest, err := tlv.Decode(data); err == nil && tag.Tag == 0x5C {
		var object tlv.Tag
		for _, b := range tag.Value {
			object = object<<8 | tlv.Tag(b)
		}
		value, _, err := tlv.Decode(rest)
		if err != nil {
			return nil, err
		}
		if c.failOnce != 0 && object == c.failOnce {
			c.failOnce = 0
			return []byte{0x6F, 0x00}, nil // no precise diagnosis
		}
		size = len(value.Value)
	}
	for _, p := range parts[:len(parts)-1] {
		if _, err := c.Card.Transmit(ctx, p); err != nil {
			return nil, err
		}
	}
	answer, err := c.Card.Transmit(ctx, parts[len(parts)-1])
	if err == nil && bytes.HasSuffix(answer, []byte{0x6A, 0x84}) { // not enough memory
		c.refused = append(c.refused, size)
	}
	return answer, err
}

// personEnrollment is A. Person's enrollment, with a portrait and synthetic
// fingerprints.
func personEnrollment(t *testing.T, p *PKI) *Enrollment {
	t.Helper()
	h, err := p.config.NewCardholder(cardholderFile(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fp, err := SyntheticFingerprints()
	if err != nil {
		t.Fatal(err)
	}
	return &Enrollment{
		Cardholder:        h,
		FacialImage:       portrait(300, 400), // small: these tests are not of the image
		Fingerprints:      fp,
		AdministrationKey: pivtest.DefaultAdministrationKey,
		PIN:               pin,
	}
}

func selectCard(t *testing.T, card iso7816.Transmitter) *piv.Card {
	t.Helper()
	c, err := piv.Select(t.Context(), card)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// coversEverything checks that the card's Security Object verifies, and
// covers every object an enrollment writes.
func coversEverything(t *testing.T, p *PKI, c *piv.Card) {
	t.Helper()
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte(testPIN)); err != nil {
		t.Fatal(err)
	}
	opts := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	opts.Roots.AddCert(authority(t, p, DefaultNames(time.Now()).Root).Certificate)
	opts.Intermediates.AddCert(authority(t, p, p.config.IssuingCA).Certificate)
	covered, err := c.VerifySecurityObject(t.Context(), opts)
	if err != nil {
		t.Fatalf("the Security Object: %v", err)
	}
	for _, tag := range []tlv.Tag{piv.ObjectCapability, piv.ObjectCHUID, piv.ObjectPrintedInformation, piv.ObjectFacialImage, piv.ObjectFingerprints} {
		if !slices.Contains(covered, tag) {
			t.Errorf("the Security Object does not cover %X", uint32(tag))
		}
	}
}

// A card that holds less than SP 800-73-5's containers, as a YubiKey does:
// the facial image is made smaller each time the card refuses it, until it
// fits, and the card's capacity is journaled.
func TestEnrollSmallCard(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	card := smallCard(3052)
	c := selectCard(t, card)
	e := personEnrollment(t, p)
	e.FacialImage = portrait(800, 1000) // too large for the card at first
	out, err := p.Enroll(t.Context(), c, e)
	if err != nil {
		t.Fatal(err)
	}
	if len(card.refused) == 0 {
		t.Error("the card refused nothing: the facial image was not tried at its container's size")
	}
	t.Logf("the card refused facial images of %v bytes, and took %+v", card.refused, out.FacialImage)
	if f := out.FacialImage; f.Bytes == 0 || f.Bytes > 3052 || f.Width != 480 {
		t.Errorf("the facial image: %+v", f)
	}
	if c := out.Journal.ObjectCapacity; c == 0 || c >= facialImageMax {
		t.Errorf("the journal's capacity: %d", c)
	}
	coversEverything(t, p, c)
}

// Where the card's capacity is known, the facial image is made to fit it at
// once.
func TestEnrollMaxObjectSize(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	card := smallCard(3052)
	e := personEnrollment(t, p)
	e.MaxObjectSize = 3052
	if _, err := p.Enroll(t.Context(), selectCard(t, card), e); err != nil {
		t.Fatal(err)
	}
	if len(card.refused) != 0 {
		t.Errorf("the card refused objects of %v bytes", card.refused)
	}
}

// An enrollment that stops resumes where it stopped, on the same card and no
// other, and issues no certificate again.
func TestEnrollResume(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	card := &testCard{Card: pivtest.NewCard(), failOnce: piv.ObjectFacialImage}
	c := selectCard(t, card)
	e := personEnrollment(t, p)
	if _, err := p.Enroll(t.Context(), c, e); err == nil {
		t.Fatal("the facial image failed, and the enrollment did not")
	}
	j, err := p.Journal(e.Cardholder.CardUUID.String())
	if err != nil {
		t.Fatal(err)
	}
	if j.Finished || !j.done("key-9e") || !j.done(stepCHUID) || j.done(stepFacialImage) || len(j.Certificates) != 4 {
		t.Fatalf("the journal: %+v", j)
	}

	if _, err := p.Enroll(t.Context(), selectCard(t, pivtest.NewCard()), e); err == nil {
		t.Error("resumed on another card")
	}

	out, err := p.Enroll(t.Context(), c, e)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Journal.Finished || len(out.Certificates) != 0 {
		t.Errorf("resumed: finished %v, %d certificates issued again", out.Journal.Finished, len(out.Certificates))
	}
	coversEverything(t, p, c)
	if _, err := p.Enroll(t.Context(), c, e); !errors.Is(err, ErrEnrolled) {
		t.Errorf("enrolled twice: %v", err)
	}
}

// A certificate the card did not take is revoked, and the slot's key
// generated and certified again.
func TestEnrollRevokesWhatTheCardDidNotTake(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	const signatureCertificate = tlv.Tag(0x5FC10A) // 9C's certificate
	card := &testCard{Card: pivtest.NewCard(), failOnce: signatureCertificate}
	c := selectCard(t, card)
	e := personEnrollment(t, p)
	if _, err := p.Enroll(t.Context(), c, e); err == nil {
		t.Fatal("9C's certificate failed, and the enrollment did not")
	}
	if _, err := p.Enroll(t.Context(), c, e); err != nil {
		t.Fatal(err)
	}
	rs, err := p.Records()
	if err != nil {
		t.Fatal(err)
	}
	var valid, revoked int
	for i := range rs {
		if rs[i].CardUUID == e.Cardholder.CardUUID.String() && rs[i].Kind == "9c" {
			if rs[i].Revoked != nil {
				revoked++
			} else {
				valid++
			}
		}
	}
	if valid != 1 || revoked != 1 {
		t.Errorf("9C: %d valid and %d revoked certificates, not one of each", valid, revoked)
	}
}

// A facial image stored as JPEG, where JPEG 2000 is not wanted.
func TestEnrollJPEG(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	c := selectCard(t, pivtest.NewCard())
	e := personEnrollment(t, p)
	e.FacialFormat = FacialJPEG
	out, err := p.Enroll(t.Context(), c, e)
	if err != nil {
		t.Fatal(err)
	}
	if out.FacialImage.Format != FacialJPEG {
		t.Errorf("stored as %v", out.FacialImage.Format)
	}
	if err := c.VerifyPIN(t.Context(), piv.ApplicationPIN, []byte(testPIN)); err != nil {
		t.Fatal(err)
	}
	face, err := c.Get[piv.FacialImage](t.Context())
	if err != nil {
		t.Fatal(err)
	}
	rec, err := face.CBEFF()
	if err != nil {
		t.Fatal(err)
	}
	facial, err := rec.Facial()
	if err != nil {
		t.Fatal(err)
	}
	if fi := facial.Images[0]; fi.DataType != 0 {
		t.Errorf("the image's data type is %d, not JPEG's 0", fi.DataType)
	}
	if _, err := jpeg.Decode(bytes.NewReader(facial.Images[0].Image)); err != nil {
		t.Errorf("the image is no JPEG: %v", err)
	}
}

// grainy is a photograph full of detail: noise over a gradient, which
// compresses badly.
func grainy(w, h int) image.Image {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	rng := rand.New(rand.NewPCG(3, 4))
	for y := range h {
		for x := range w {
			n := rng.NormFloat64() * 45
			img.Set(x, y, color.RGBA{clamp(120 + n), clamp(110 + n*0.8), clamp(100 + n*0.6), 0xFF})
		}
	}
	return img
}

// A photograph too detailed for the card even at the least quality is
// scaled down until it fits, and the enrollment warns where it is narrower
// than SP 800-76-2 has a face be.
func TestEnrollDetailedPhoto(t *testing.T) {
	p := newPKI(t, ProfilePIV)
	e := personEnrollment(t, p)
	e.FacialImage, e.MaxObjectSize = grainy(800, 1000), 3052
	out, err := p.Enroll(t.Context(), selectCard(t, smallCard(3052)), e)
	if err != nil {
		t.Fatal(err)
	}
	f := out.FacialImage
	t.Logf("the facial image went on at %+v", f)
	if f.Width >= facialMaxWidth || f.Bytes > 3052 || abs(f.Width*5-f.Height*4) > 5 { // 4:5, give or take rounding
		t.Errorf("the facial image: %+v", f)
	}
	if warned := slices.ContainsFunc(out.Warnings, func(w string) bool { return strings.Contains(w, "pixels wide") }); warned != (f.Width < facialMinWidth) {
		t.Errorf("width %d, warnings %q", f.Width, out.Warnings)
	}
}

func abs(n int) int { return max(n, -n) }
