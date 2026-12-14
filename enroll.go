package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"image"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
	"uuid"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/smartcard-go/piv"
)

// Enrollment is what a card is enrolled with.
type Enrollment struct {
	// Cardholder is the card and its holder: NewCardholder makes one. To
	// resume an enrollment, only its CardUUID counts: the rest is the
	// journal's.
	Cardholder *Cardholder

	// FacialImage is the holder's photograph, for the Cardholder Facial
	// Image, if any: scaled down and compressed to fit the card, in
	// FacialFormat, JPEG 2000 by default.
	FacialImage  image.Image
	FacialFormat FacialFormat

	// Fingerprints is the holder's fingerprint minutiae, an INCITS 378
	// record, for the Cardholder Fingerprints, if any.
	Fingerprints []byte

	// MaxObjectSize is the most bytes the card holds of one object, where it
	// is known to hold less than SP 800-73-5 sizes the containers at: a
	// YubiKey's 3,052. Zero, and the facial image is fitted to the card by
	// trial: smaller each time the card refuses it for want of memory.
	MaxObjectSize int

	// AdministrationKey is the card's PIV Card Application Administration
	// Key, 9B, and AdministrationAlgorithm its algorithm: by default the one
	// its length says, AES-192 then 3DES for 24 bytes.
	AdministrationKey       []byte
	AdministrationAlgorithm piv.Algorithm

	// PIN gives the card's PIN: the PIV Card Application PIN, or the Global
	// PIN where the card puts it first. The keys that want it use it to
	// prove the card holds them, and the Security Object to read back the
	// objects it guards.
	PIN func(piv.Reference) ([]byte, error)
}

// Enrolled is what was written to the card.
type Enrolled struct {
	Journal      *Journal
	Certificates map[piv.Slot]*x509.Certificate // issued in this run
	FacialImage  FacialImageInfo                // where it was written in this run
	Warnings     []string
}

// Journal is an enrollment's progress, in enrolled/<Card UUID>.json: what
// lets it resume where it stopped, on the same card.
type Journal struct {
	Cardholder *Cardholder `json:"cardholder"`
	Started    time.Time   `json:"started"`
	Updated    time.Time   `json:"updated"`
	Done       []string    `json:"done"`     // the steps done, in order
	Finished   bool        `json:"finished"` // every step done

	// Certificates is the serial of each slot's certificate, as written.
	Certificates map[string]string `json:"certificates"`

	// ObjectCapacity is the most an object of the card may take, as far as
	// it is known: less than the last size the card refused. Zero where
	// nothing was refused.
	ObjectCapacity int `json:"object_capacity,omitempty"`
}

func (j *Journal) done(step string) bool { return slices.Contains(j.Done, step) }

// ErrEnrolled is a card enrolled already.
var ErrEnrolled = errors.New("pki: the card is enrolled already")

// enrolledSlots are the slots a card is enrolled in.
var enrolledSlots = []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuthentication}

// The steps of an enrollment, after a slot's: each writes one object.
const (
	stepCapability     = "capability-container"
	stepCHUID          = "chuid"
	stepPrinted        = "printed-information"
	stepFacialImage    = "facial-image"
	stepFingerprints   = "fingerprints"
	stepSecurityObject = "security-object"
)

// enrollment is one run of an enrollment: the card, and what the steps
// share.
type enrollment struct {
	p         *PKI
	card      *piv.Card
	e         *Enrollment
	j         *Journal
	out       *Enrolled
	now       time.Time
	issuer    *Authority
	issuerKey crypto.Signer
	signer    *Authority
	signerKey crypto.Signer
	hash      crypto.Hash
	chuid     *piv.CHUID
}

// Enroll personalizes card for e's cardholder, in the transaction the caller
// holds, in steps:
//
//   - for each of 9A, 9C, 9D and 9E, a key generated on the card, proven
//     held by it, certified by the issuing CA and written;
//   - the Card Capability Container, the CHUID, the Printed Information, and
//     the facial image and fingerprints where there are any, each signed with
//     the content signing key, the facial image fitted to what the card holds;
//   - the Security Object over every object as the card holds it.
//
// Each step done is journaled. Where an enrollment of the card's Card UUID
// stopped, Enroll resumes it on the same card: the steps done are skipped,
// and a certificate issued in a step that did not finish is revoked. It
// changes neither the PIN, the PUK, nor the Administration Key: those are the
// card's owner's.
func (p *PKI) Enroll(ctx context.Context, card *piv.Card, e *Enrollment) (*Enrolled, error) {
	if e == nil || e.Cardholder == nil {
		return nil, errors.New("pki: no cardholder")
	}
	if e.PIN == nil {
		return nil, errors.New("pki: no PIN source")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	en := &enrollment{p: p, card: card, e: e, now: p.now(), out: &Enrolled{Certificates: map[piv.Slot]*x509.Certificate{}}}
	var err error
	if en.j, err = p.journal(e.Cardholder.CardUUID.String()); err == nil {
		if en.j.Finished {
			return nil, fmt.Errorf("%w: %s", ErrEnrolled, e.Cardholder.CardUUID)
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		en.j = &Journal{Cardholder: e.Cardholder, Started: en.now, Certificates: map[string]string{}}
	} else {
		return nil, err
	}
	en.out.Journal = en.j
	if err := en.prepare(ctx); err != nil {
		return en.out, err
	}
	for _, s := range en.steps() {
		if en.j.done(s.name) {
			continue
		}
		if err := s.run(ctx); err != nil {
			return en.out, fmt.Errorf("pki: %s: %w", s.name, err)
		}
		en.j.Done = append(en.j.Done, s.name)
		if err := en.save(); err != nil {
			return en.out, err
		}
	}
	en.j.Finished = true
	return en.out, en.save()
}

// Journal is the journal of the enrollment of the card whose Card UUID is
// cardUUID.
func (p *PKI) Journal(cardUUID string) (*Journal, error) {
	id, err := uuid.Parse(cardUUID)
	if err != nil {
		return nil, fmt.Errorf("pki: invalid card UUID %q: %w", cardUUID, err)
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.journal(id.String())
}

func (p *PKI) journal(cardUUID string) (*Journal, error) {
	var j Journal
	if err := readJSON(p.journalPath(cardUUID), &j); err != nil {
		return nil, err
	}
	return &j, nil
}

func (p *PKI) journalPath(cardUUID string) string {
	return filepath.Join(p.dir, "enrolled", filepath.Base(cardUUID)+".json")
}

// save writes the journal: private, as it names the cardholder.
func (en *enrollment) save() error {
	en.j.Updated = en.p.now()
	d := filepath.Join(en.p.dir, "enrolled")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	return writeJSON(en.p.journalPath(en.j.Cardholder.CardUUID.String()), en.j, 0o600)
}

// prepare opens the keys, checks the card's dates, authenticates the
// administrator, and, resuming, that the card is the one enrolled so far.
func (en *enrollment) prepare(ctx context.Context) error {
	var err error
	if en.issuerKey, en.issuer, err = en.p.signerByName(en.p.config.IssuingCA); err != nil {
		return err
	}
	if en.signerKey, en.signer, err = en.p.signerByName(en.p.config.ContentSigning); err != nil {
		return err
	}
	en.hash = hashFor(en.signer.Certificate)
	h := en.j.Cardholder
	if h.Expiry.After(en.issuer.Certificate.NotAfter) {
		return fmt.Errorf("pki: the card would expire on %s, after the issuing CA %s does, on %s",
			h.Expiry.Format(time.DateOnly), en.issuer.Name, en.issuer.Certificate.NotAfter.Format(time.DateOnly))
	}
	if h.Expiry.After(en.signer.Certificate.NotAfter) {
		en.out.Warnings = append(en.out.Warnings, fmt.Sprintf("the card outlives its content signing certificate, %s, which expires on %s: "+
			"a relying party that checks the CHUID's signature as of the day it reads it will refuse it after then",
			en.signer.Name, en.signer.Certificate.NotAfter.Format(time.DateOnly)))
	}
	if err := authenticateAdministrator(ctx, en.card, en.e.AdministrationKey, en.e.AdministrationAlgorithm); err != nil {
		return err
	}
	en.card.SetPINPrompt(func(_ context.Context, ref piv.Reference) ([]byte, error) {
		return en.e.PIN(ref)
	})
	return en.sameCard(ctx)
}

// sameCard checks, resuming, that the card holds what the journal says was
// written to it: the certificates, and the CHUID.
func (en *enrollment) sameCard(ctx context.Context) error {
	for slot, serial := range en.j.Certificates {
		s, err := slotOf(slot)
		if err != nil {
			return err
		}
		cert, err := en.card.Certificate(ctx, s)
		if err != nil || serialHex(cert.SerialNumber) != serial {
			return fmt.Errorf("pki: this is not the card whose enrollment stopped: its %v certificate is not %s", s, serial)
		}
	}
	if en.j.done(stepCHUID) {
		chuid, err := en.card.CHUID(ctx)
		if err != nil || chuid.CardUUID != en.j.Cardholder.CardUUID {
			return fmt.Errorf("pki: this is not the card whose enrollment stopped: its CHUID does not name %s", en.j.Cardholder.CardUUID)
		}
		en.chuid = chuid
	}
	return nil
}

type step struct {
	name string
	run  func(context.Context) error
}

// steps are the enrollment's steps, in order.
func (en *enrollment) steps() []step {
	var steps []step
	for _, s := range enrolledSlots {
		steps = append(steps, step{"key-" + slotKind(s), func(ctx context.Context) error { return en.enrollSlot(ctx, s) }})
	}
	steps = append(steps,
		step{stepCapability, func(ctx context.Context) error { return en.put(ctx, newCapabilityContainer()) }},
		step{stepCHUID, en.writeCHUID},
	)
	if en.j.Cardholder.Printed != nil {
		steps = append(steps, step{stepPrinted, func(ctx context.Context) error { return en.put(ctx, *en.j.Cardholder.Printed) }})
	}
	if en.e.FacialImage != nil || en.j.done(stepFacialImage) {
		steps = append(steps, step{stepFacialImage, en.writeFacialImage})
	}
	if en.e.Fingerprints != nil || en.j.done(stepFingerprints) {
		steps = append(steps, step{stepFingerprints, en.writeFingerprints})
	} else {
		en.out.Warnings = append(en.out.Warnings, "no fingerprints: FIPS 201-3 has a PIV card hold two")
	}
	return append(steps, step{stepSecurityObject, en.writeSecurityObject})
}

// enrollSlot generates a key in slot, has the card prove it holds it, and
// certifies it. A certificate it issued for a key the card did not take,
// now or in a run that stopped, is revoked: the next run generates another.
func (en *enrollment) enrollSlot(ctx context.Context, slot piv.Slot) error {
	h := en.j.Cardholder
	if err := en.revokeStray(slot); err != nil {
		return err
	}
	alg, err := en.p.config.Algorithms.Card.PIV()
	if err != nil {
		return err
	}
	key, err := en.card.GenerateKey(ctx, slot, alg)
	if err != nil {
		return err
	}
	if slot == piv.SlotKeyManagement {
		err = proveKeyEstablishment(ctx, key)
	} else {
		err = proveSigning(ctx, key)
	}
	if err != nil {
		return fmt.Errorf("the card does not prove it holds the key it generated: %w", err)
	}
	tmpl, err := en.p.config.cardTemplate(slot, key.Public(), h, en.issuer.Name, en.now)
	if err != nil {
		return err
	}
	cert, err := en.p.issue(en.issuer, en.issuerKey, tmpl, key.Public(), &Record{Kind: slotKind(slot), CardUUID: h.CardUUID.String()})
	if err != nil {
		return err
	}
	if err := en.card.PutCertificate(ctx, slot, cert); err != nil {
		if _, rerr := en.p.revoke(serialHex(cert.SerialNumber), ReasonSuperseded); rerr != nil {
			err = errors.Join(err, rerr)
		}
		return err
	}
	en.j.Certificates[slotKind(slot)] = serialHex(cert.SerialNumber)
	en.out.Certificates[slot] = cert
	return nil
}

// revokeStray revokes the certificates of the card's slot that the journal
// does not have written: issued by a run that stopped before it wrote them.
func (en *enrollment) revokeStray(slot piv.Slot) error {
	rs, err := en.p.records()
	if err != nil {
		return err
	}
	kind, card := slotKind(slot), en.j.Cardholder.CardUUID.String()
	for i := range rs {
		r := &rs[i]
		if r.CardUUID == card && r.Kind == kind && r.Revoked == nil && r.Serial != en.j.Certificates[kind] {
			if _, err := en.p.revoke(r.Serial, ReasonSuperseded); err != nil {
				return err
			}
		}
	}
	return nil
}

func (en *enrollment) put(ctx context.Context, o piv.DataObject) error {
	if err := en.card.Put(ctx, o); err != nil {
		return fmt.Errorf("writing the object %X: %w", uint32(o.Tag()), err)
	}
	return nil
}

// writeCHUID writes the CHUID, signed with the content signing key.
func (en *enrollment) writeCHUID(ctx context.Context) error {
	h := en.j.Cardholder
	fascn, err := h.FASCN.MarshalBinary()
	if err != nil {
		return err
	}
	chuid, err := piv.CHUID{FASCN: fascn, CardUUID: h.CardUUID, CardholderUUID: h.CardholderUUID, Expiry: h.Expiry}.Signed(en.signer.Certificate, en.signerKey, en.hash)
	if err != nil {
		return err
	}
	if err := en.put(ctx, chuid); err != nil {
		return err
	}
	en.chuid = &chuid
	return nil
}

// writeFacialImage writes the facial image, as large as the card holds:
// where the card refuses it for want of memory, smaller, until it takes it.
func (en *enrollment) writeFacialImage(ctx context.Context) error {
	if en.e.FacialImage == nil {
		return errors.New("resuming, the facial image is wanted again: it is not journaled")
	}
	budget := facialImageMax
	for _, c := range []int{en.e.MaxObjectSize, en.j.ObjectCapacity} {
		if c > 0 {
			budget = min(budget, c)
		}
	}
	for {
		face, info, err := facialImage(en.e.FacialImage, en.e.FacialFormat, budget, en.chuid, en.signer.Certificate, en.signerKey, en.hash, en.now)
		if err != nil {
			return err
		}
		err = en.card.Put(ctx, face)
		if !errors.Is(err, iso7816.ErrNotEnoughMemory) {
			if err != nil {
				return fmt.Errorf("writing the facial image: %w", err)
			}
			en.out.FacialImage = info
			if info.Width < facialMinWidth {
				en.out.Warnings = append(en.out.Warnings, fmt.Sprintf("the facial image is %d pixels wide: SP 800-76-2 has the face at least %d", info.Width, facialMinWidth))
			}
			return nil
		}
		// The card holds less than this: try three quarters of it.
		en.j.ObjectCapacity = info.Bytes - 1
		if err := en.save(); err != nil {
			return err
		}
		if budget = info.Bytes * 3 / 4; budget < facialImageLeast {
			return fmt.Errorf("%w: the card refuses a facial image of %d bytes, and a smaller one is no face", errTooLarge, info.Bytes)
		}
	}
}

// writeFingerprints writes the fingerprints.
func (en *enrollment) writeFingerprints(ctx context.Context) error {
	if en.e.Fingerprints == nil {
		return errors.New("resuming, the fingerprints are wanted again: they are not journaled")
	}
	fp, err := fingerprints(en.e.Fingerprints, en.chuid, en.signer.Certificate, en.signerKey, en.hash, en.now)
	if err != nil {
		return err
	}
	if c := en.j.ObjectCapacity; c > 0 {
		if v, err := fp.MarshalBinary(); err == nil && len(v) > c {
			return fmt.Errorf("%w: the fingerprints take %d bytes, and the card holds %d", errTooLarge, len(v), c)
		}
	}
	return en.put(ctx, fp)
}

// stepObjects are the objects each step writes.
var stepObjects = map[string]tlv.Tag{
	stepCapability:   piv.ObjectCapability,
	stepCHUID:        piv.ObjectCHUID,
	stepPrinted:      piv.ObjectPrintedInformation,
	stepFacialImage:  piv.ObjectFacialImage,
	stepFingerprints: piv.ObjectFingerprints,
}

// writeSecurityObject writes the Security Object over every object written,
// and the card's Discovery Object, as SP 800-73-5 part 1 §3.1.7 has it, each
// as the card holds it: read back, so that objects written in an earlier run
// are covered as they are. The PIN is verified, for those it guards.
func (en *enrollment) writeSecurityObject(ctx context.Context) error {
	if en.e.PIN == nil {
		return errors.New("pki: no PIN source")
	}
	ref, err := en.card.PrimaryPIN(ctx)
	if err != nil {
		return err
	}
	pin, err := en.e.PIN(ref)
	if err != nil {
		return err
	}
	err = en.card.VerifyPIN(ctx, ref, pin)
	clear(pin)
	if err != nil {
		return fmt.Errorf("the PIN, to read back the objects it guards: %w", err)
	}
	values := map[tlv.Tag][]byte{}
	for _, name := range en.j.Done {
		tag, ok := stepObjects[name]
		if !ok {
			continue
		}
		if values[tag], err = en.card.Object(ctx, tag); err != nil {
			return fmt.Errorf("reading back the object %X: %w", uint32(tag), err)
		}
	}
	if discovery, err := en.card.Object(ctx, piv.ObjectDiscovery); err == nil {
		values[piv.ObjectDiscovery] = discovery
	} else if !errors.Is(err, iso7816.ErrFileNotFound) {
		return err
	}
	so, err := piv.NewSecurityObject(values, en.signer.Certificate, en.signerKey, en.hash)
	if err != nil {
		return err
	}
	return en.put(ctx, *so)
}

// newCapabilityContainer is a Card Capability Container, SP 800-73-5 part 1
// table 9: a card identifier of the GSC-RID, an unregistered manufacturer
// (FF), a card type of 02 and fourteen random bytes; versions 2.1 of the
// container and its grammar; and the PIV data model.
func newCapabilityContainer() piv.CapabilityContainer {
	id := make([]byte, 21)
	copy(id, []byte{0xA0, 0x00, 0x00, 0x01, 0x16, 0xFF, 0x02})
	_, _ = rand.Read(id[7:])
	return piv.CapabilityContainer{
		CardIdentifier:   id,
		ContainerVersion: []byte{0x21},
		GrammarVersion:   []byte{0x21},
		PKCS15:           []byte{0x00},
		DataModel:        piv.DataModelPIV,
	}
}

// slotKind is a slot as a record and a journal name it: 9a, 9c, 9d or 9e.
func slotKind(s piv.Slot) string { return fmt.Sprintf("%02x", byte(s)) }

func slotOf(kind string) (piv.Slot, error) {
	for _, s := range enrolledSlots {
		if slotKind(s) == kind {
			return s, nil
		}
	}
	return 0, fmt.Errorf("pki: the journal names a slot %q", kind)
}

// authenticateAdministrator authenticates the administrator with key: alg,
// or else the algorithm its length says, trying AES-192 and then 3DES for
// 24 bytes, as cards made before SP 800-78-5 have 3DES.
func authenticateAdministrator(ctx context.Context, card *piv.Card, key []byte, alg piv.Algorithm) error {
	if len(key) == 0 {
		return errors.New("pki: no PIV Card Application Administration Key")
	}
	algs := []piv.Algorithm{alg}
	if alg == 0 {
		switch len(key) {
		case 16:
			algs = []piv.Algorithm{piv.AES128}
		case 24:
			algs = []piv.Algorithm{piv.AES192, piv.TripleDES}
		case 32:
			algs = []piv.Algorithm{piv.AES256}
		default:
			return fmt.Errorf("pki: an Administration Key of %d bytes, not 16, 24 or 32", len(key))
		}
	}
	var errs []error
	for _, a := range algs {
		err := card.AuthenticateAdministrator(ctx, a, key)
		if err == nil {
			return nil
		}
		errs = append(errs, fmt.Errorf("%v: %w", a, err))
	}
	return fmt.Errorf("pki: the PIV Card Application Administration Key: %w", errors.Join(errs...))
}

// proveSigning has the card sign a certificate request with key: proof that
// the card holds the key it said it generated.
func proveSigning(ctx context.Context, key *piv.Key) error {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "proof of possession"}},
		key.Signer(ctx))
	if err != nil {
		return err
	}
	req, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return err
	}
	if err := req.CheckSignature(); err != nil {
		return err
	}
	if !samePublicKey(req.PublicKey, key.Public()) {
		return errors.New("the request names another key")
	}
	return nil
}

// proveKeyEstablishment has the card establish a key with key, which PIV
// forbids to sign: for an elliptic-curve key, ECDH with a key made for it,
// whose shared secret the PKI computes too; for RSA, a random challenge
// decrypted.
func proveKeyEstablishment(ctx context.Context, key *piv.Key) error {
	switch pub := key.Public().(type) {
	case *ecdsa.PublicKey:
		cardKey, err := pub.ECDH()
		if err != nil {
			return err
		}
		mine, err := cardKey.Curve().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		want, err := mine.ECDH(cardKey)
		if err != nil {
			return err
		}
		defer clear(want)
		got, err := key.ECDH(ctx, mine.PublicKey())
		if err != nil {
			return err
		}
		defer clear(got)
		if subtle.ConstantTimeCompare(got, want) != 1 {
			return errors.New("the card's shared secret is not the key's")
		}
		return nil
	case *rsa.PublicKey:
		challenge := make([]byte, 32)
		defer clear(challenge)
		_, _ = rand.Read(challenge)
		ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, challenge, nil)
		if err != nil {
			return err
		}
		got, err := key.Decrypt(ctx, ciphertext, &rsa.OAEPOptions{Hash: crypto.SHA256})
		if err != nil {
			return err
		}
		defer clear(got)
		if subtle.ConstantTimeCompare(got, challenge) != 1 {
			return errors.New("the card decrypts the challenge to something else")
		}
		return nil
	}
	return fmt.Errorf("a key of type %T", key.Public())
}

// samePublicKey reports whether a and b are the same public key.
func samePublicKey(a, b crypto.PublicKey) bool {
	k, ok := a.(interface {
		Equal(other crypto.PublicKey) bool
	})
	return ok && k.Equal(b)
}
