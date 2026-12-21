package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg" // register JPEG decoder for portraits
	_ "image/png"  // register PNG decoder for portraits
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/smartcard-go/iso7816/tlv"
	"github.com/smartcard-go/piv"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
	"github.com/smartcard-go/piv-pki/internal/num"
	"github.com/smartcard-go/piv-pki/internal/telemetry"
)

// CreateEnrollmentTokenParams configures a one-time enrollment token.
type CreateEnrollmentTokenParams struct {
	CardUUID            string
	Slots               []string
	Escrow9D            bool
	IssueCVC            bool
	IncludeFacial       bool
	IncludeFingerprints bool
	RequireAttestation  bool
	TTLMinutes          int32
	Actor               string
}

// CreateEnrollmentToken issues a one-time enrollment secret for a card.
func (e *Engine) CreateEnrollmentToken(ctx context.Context, p CreateEnrollmentTokenParams) (sqlcgen.EnrollmentToken, string, error) {
	if _, err := e.q.GetCard(ctx, p.CardUUID); err != nil {
		return sqlcgen.EnrollmentToken{}, "", ErrNotFound
	}
	slots := p.Slots
	if len(slots) == 0 {
		slots = []string{"9a", "9c", "9d", "9e"}
	}
	for i, s := range slots {
		sl, err := pki.ParseSlot(s)
		if err != nil {
			return sqlcgen.EnrollmentToken{}, "", err
		}
		slots[i] = pki.FormatSlot(sl)
	}
	ttl := int(p.TTLMinutes)
	if ttl <= 0 {
		ttl = 30
	}
	raw, err := auth.RandomToken(32)
	if err != nil {
		return sqlcgen.EnrollmentToken{}, "", err
	}
	secret := "enroll_" + raw
	now := e.now()
	row := sqlcgen.EnrollmentToken{
		ID:                  uuid.NewV4().String(),
		TokenHash:           auth.HashToken(secret),
		CardUuid:            p.CardUUID,
		SlotsCsv:            strings.Join(slots, ","),
		Escrow9d:            boolInt(p.Escrow9D),
		IssueCvc:            boolInt(p.IssueCVC),
		IncludeFacial:       boolInt(p.IncludeFacial),
		IncludeFingerprints: boolInt(p.IncludeFingerprints),
		RequireAttestation:  boolInt(p.RequireAttestation),
		ExpiresAt:           now.Add(time.Duration(ttl) * time.Minute).Format(time.RFC3339),
		CreatedAt:           now.Format(time.RFC3339),
	}
	if err := e.q.InsertEnrollmentToken(ctx, sqlcgen.InsertEnrollmentTokenParams{
		ID:                  row.ID,
		TokenHash:           row.TokenHash,
		CardUuid:            row.CardUuid,
		SlotsCsv:            row.SlotsCsv,
		Escrow9d:            row.Escrow9d,
		IssueCvc:            row.IssueCvc,
		IncludeFacial:       row.IncludeFacial,
		IncludeFingerprints: row.IncludeFingerprints,
		RequireAttestation:  row.RequireAttestation,
		ExpiresAt:           row.ExpiresAt,
		CreatedAt:           row.CreatedAt,
	}); err != nil {
		return sqlcgen.EnrollmentToken{}, "", err
	}
	e.audit(ctx, p.Actor, "enrollment.create_token", "card", p.CardUUID, "slots="+row.SlotsCsv)
	return row, secret, nil
}

// RevokeEnrollmentToken invalidates an unused enrollment token.
func (e *Engine) RevokeEnrollmentToken(ctx context.Context, id, actor string) error {
	if err := e.q.RevokeEnrollmentToken(ctx, sqlcgen.RevokeEnrollmentTokenParams{
		RevokedAt: sql.NullString{String: e.now().Format(time.RFC3339), Valid: true},
		ID:        id,
	}); err != nil {
		return err
	}
	e.audit(ctx, actor, "enrollment.revoke_token", "enrollment_token", id, "")
	return nil
}

func (e *Engine) lookupEnrollmentToken(ctx context.Context, secret string) (sqlcgen.EnrollmentToken, error) {
	if strings.TrimSpace(secret) == "" {
		return sqlcgen.EnrollmentToken{}, ErrInvalidToken
	}
	tok, err := e.q.GetEnrollmentTokenByHash(ctx, auth.HashToken(strings.TrimSpace(secret)))
	if err != nil {
		return sqlcgen.EnrollmentToken{}, ErrInvalidToken
	}
	if tok.UsedAt.Valid || tok.RevokedAt.Valid {
		return sqlcgen.EnrollmentToken{}, ErrInvalidToken
	}
	exp, err := time.Parse(time.RFC3339, tok.ExpiresAt)
	if err != nil || e.now().After(exp) {
		return sqlcgen.EnrollmentToken{}, ErrInvalidToken
	}
	return tok, nil
}

// EnrollmentPlan describes what the client CLI must generate and write.
type EnrollmentPlan struct {
	Token         sqlcgen.EnrollmentToken
	Card          sqlcgen.Card
	Cardholder    sqlcgen.Cardholder
	Slots         []string
	KeyAlgorithm  string
	MaxObjectSize int32
}

// GetEnrollment returns the enrollment plan for a valid one-time token.
func (e *Engine) GetEnrollment(ctx context.Context, secret string) (*EnrollmentPlan, error) {
	cfg, err := e.Config()
	if err != nil {
		return nil, err
	}
	tok, err := e.lookupEnrollmentToken(ctx, secret)
	if err != nil {
		return nil, err
	}
	card, err := e.q.GetCard(ctx, tok.CardUuid)
	if err != nil {
		return nil, ErrNotFound
	}
	holder, err := e.q.GetCardholder(ctx, card.CardholderID)
	if err != nil {
		return nil, ErrNotFound
	}
	return &EnrollmentPlan{
		Token:         tok,
		Card:          card,
		Cardholder:    holder,
		Slots:         strings.Split(tok.SlotsCsv, ","),
		KeyAlgorithm:  cfg.Algorithms.Card.String(),
		MaxObjectSize: num.ClampNonNegInt32(card.MaxObjectSize),
	}, nil
}

// SlotKeyInput is a public key generated on the PIV card (SPKI DER).
type SlotKeyInput struct {
	Slot                string
	SPKIDER             []byte
	AttestationDER      []byte
	AttestationChainDER [][]byte
}

// IssuedSlotArtifact is the signed certificate (and optional escrowed PKCS#8 key).
type IssuedSlotArtifact struct {
	Slot               string
	CertDER            []byte
	Serial             string
	PrivateKeyPKCS8DER []byte
}

// IssuedArtifacts holds all signed certificates and PIV data objects.
type IssuedArtifacts struct {
	Slots           []IssuedSlotArtifact
	CHUIDDER        []byte
	CCCDER          []byte
	DiscoveryDER    []byte
	PrintedInfoDER  []byte
	FacialImageDER  []byte
	FingerprintsDER []byte
	CVCDER          []byte
}

// SubmitPublicKeys signs slot certificates, optionally generates & escrows 9D,
// and builds signed PIV data objects (CHUID, CCC, Discovery, PrintedInformation,
// optional FacialImage JPEG 2000 CBEFF, optional Fingerprints CBEFF, optional CVC).
func (e *Engine) SubmitPublicKeys(ctx context.Context, secret string, keys []SlotKeyInput, smSPKIDER []byte, maxObjSize int32) (*IssuedArtifacts, error) {
	tok, err := e.lookupEnrollmentToken(ctx, secret)
	if err != nil {
		return nil, err
	}
	card, err := e.q.GetCard(ctx, tok.CardUuid)
	if err != nil {
		return nil, ErrNotFound
	}
	holder, err := e.q.GetCardholder(ctx, card.CardholderID)
	if err != nil {
		return nil, ErrNotFound
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	issuer := e.authorities[e.cfg.IssuingCA]
	signer := e.authorities[e.cfg.ContentSigning]
	if issuer == nil || issuer.signer == nil || issuer.cert == nil {
		return nil, errors.New("ca: issuing CA is not available")
	}
	if signer == nil || signer.signer == nil || signer.cert == nil {
		return nil, errors.New("ca: content signing authority is not available")
	}

	now := e.now()
	n, err := e.q.MarkEnrollmentTokenIssued(ctx, sqlcgen.MarkEnrollmentTokenIssuedParams{
		IssuedAt: sql.NullString{String: now.Format(time.RFC3339), Valid: true},
		ID:       tok.ID,
	})
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrInvalidToken
	}
	ch, err := buildPKICardholder(&e.cfg.Config, &card, &holder)
	if err != nil {
		return nil, err
	}

	// Supersede any existing active certificates for this card on re-enrollment
	// and immediately publish updated CRLs so superseded certs are revoked.
	_ = e.q.RevokeCertificatesByCard(ctx, sqlcgen.RevokeCertificatesByCardParams{
		RevokedAt:        sql.NullString{String: now.Format(time.RFC3339), Valid: true},
		RevocationReason: sql.NullInt64{Int64: int64(pki.ReasonSuperseded), Valid: true},
		CardUuid:         card.CardUuid,
	})
	_ = e.buildCRLLocked(ctx, issuer, true, now)
	_ = e.buildCRLLocked(ctx, issuer, false, now)

	bySlot, err := indexSlotKeys(keys)
	if err != nil {
		return nil, err
	}

	out := &IssuedArtifacts{}
	attested := 0
	for slotName := range strings.SplitSeq(tok.SlotsCsv, ",") {
		art, wasAttested, err := e.issueSlotCertLocked(ctx, slotName, tok.Escrow9d != 0, tok.RequireAttestation != 0, bySlot, ch, &card, &holder, issuer, now)
		if err != nil {
			return nil, err
		}
		if wasAttested {
			attested++
		}
		out.Slots = append(out.Slots, art)
	}

	if err := buildCardObjects(out, &tok, &card, &holder, ch, signer, maxObjSize, now); err != nil {
		return nil, err
	}

	if tok.IssueCvc != 0 && len(smSPKIDER) > 0 {
		out.CVCDER, err = buildCVC(smSPKIDER, ch.CardUUID[:], signer)
		if err != nil {
			return nil, err
		}
	}

	e.pending[card.CardUuid] = &pendingEnrollment{
		chuidDER: out.CHUIDDER,
		cvcDER:   out.CVCDER,
		expires:  now.Add(time.Hour),
	}
	e.auditLocked(ctx, "enrollment:"+tok.ID[:8], "enrollment.issue", "card", card.CardUuid,
		fmt.Sprintf("slots=%d attested=%d escrow=%v cvc=%v", len(out.Slots), attested, tok.Escrow9d != 0, len(out.CVCDER) > 0))
	return out, nil
}

func indexSlotKeys(keys []SlotKeyInput) (map[string]SlotKeyInput, error) {
	bySlot := make(map[string]SlotKeyInput, len(keys))
	for _, k := range keys {
		sl, err := pki.ParseSlot(k.Slot)
		if err != nil {
			return nil, err
		}
		bySlot[pki.FormatSlot(sl)] = k
	}
	return bySlot, nil
}

func (e *Engine) issueSlotCertLocked(
	ctx context.Context,
	slotName string,
	escrow9D, requireAttestation bool,
	bySlot map[string]SlotKeyInput,
	ch *pki.Cardholder,
	card *sqlcgen.Card,
	holder *sqlcgen.Cardholder,
	issuer *loadedAuthority,
	now time.Time,
) (IssuedSlotArtifact, bool, error) {
	sl, err := pki.ParseSlot(slotName)
	if err != nil {
		return IssuedSlotArtifact{}, false, err
	}
	pub, escrowedPrivDER, escrowedSigner, attested, err := e.resolveSlotKey(sl, slotName, escrow9D, requireAttestation, bySlot, now)
	if err != nil {
		return IssuedSlotArtifact{}, false, err
	}

	tmpl, err := e.cfg.CardTemplate(sl, pub, ch, issuer.row.Name, now)
	if err != nil {
		return IssuedSlotArtifact{}, false, fmt.Errorf("ca: template %s: %w", slotName, err)
	}
	cert, err := pki.SignCertificate(tmpl, issuer.cert, pub, issuer.signer)
	if err != nil {
		return IssuedSlotArtifact{}, false, fmt.Errorf("ca: sign %s: %w", slotName, err)
	}
	serial := pki.SerialHex(cert.SerialNumber)
	if err := e.recordCertificateLocked(ctx, cert, issuer.row.Name, slotName, card.CardUuid, holder.ID); err != nil {
		return IssuedSlotArtifact{}, false, err
	}

	if escrowedSigner != nil {
		wrapped, err := e.ks.Wrap(escrowedSigner)
		if err != nil {
			return IssuedSlotArtifact{}, false, fmt.Errorf("ca: wrap escrowed 9d: %w", err)
		}
		if err := e.q.InsertEscrowedKey(ctx, sqlcgen.InsertEscrowedKeyParams{
			ID:            uuid.NewV4().String(),
			CardUuid:      card.CardUuid,
			CardholderID:  holder.ID,
			Slot:          slotName,
			CertSerial:    serial,
			Algorithm:     e.cfg.Algorithms.Card.String(),
			WrappedKeyPem: string(wrapped),
			CreatedAt:     now.Format(time.RFC3339),
		}); err != nil {
			return IssuedSlotArtifact{}, false, err
		}
	}

	return IssuedSlotArtifact{
		Slot:               slotName,
		CertDER:            cert.Raw,
		Serial:             serial,
		PrivateKeyPKCS8DER: escrowedPrivDER,
	}, attested, nil
}

func (e *Engine) resolveSlotKey(
	sl piv.Slot,
	slotName string,
	escrow9D, requireAttestation bool,
	bySlot map[string]SlotKeyInput,
	now time.Time,
) (pub crypto.PublicKey, escrowedPrivDER []byte, escrowedSigner crypto.Signer, attested bool, err error) {
	if sl == piv.SlotKeyManagement && escrow9D {
		k, err := e.cfg.Algorithms.Card.Generate()
		if err != nil {
			return nil, nil, nil, false, fmt.Errorf("ca: generate escrowed 9d: %w", err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, nil, nil, false, err
		}
		return k.Public(), der, k, false, nil
	}
	in, ok := bySlot[slotName]
	if !ok {
		return nil, nil, nil, false, fmt.Errorf("ca: missing public key for slot %s", slotName)
	}
	pub, err = x509.ParsePKIXPublicKey(in.SPKIDER)
	if err != nil {
		return nil, nil, nil, false, fmt.Errorf("ca: parse slot %s SPKI: %w", slotName, err)
	}
	if requireAttestation && len(in.AttestationDER) == 0 {
		return nil, nil, nil, false, fmt.Errorf("ca: hardware attestation required for slot %s", slotName)
	}
	if len(in.AttestationDER) > 0 {
		if err := verifySlotAttestation(slotName, in.SPKIDER, in.AttestationDER, in.AttestationChainDER, e.cfg.AttestationRootsPEM, now); err != nil {
			return nil, nil, nil, false, err
		}
		attested = true
	}
	return pub, nil, nil, attested, nil
}

func buildCardObjects(
	out *IssuedArtifacts,
	tok *sqlcgen.EnrollmentToken,
	card *sqlcgen.Card,
	holder *sqlcgen.Cardholder,
	ch *pki.Cardholder,
	signer *loadedAuthority,
	maxObjSize int32,
	now time.Time,
) error {
	fascn, err := hex.DecodeString(card.FascnHex)
	if err != nil {
		return fmt.Errorf("ca: decode fascn: %w", err)
	}
	chuid, err := piv.CHUID{
		FASCN:          fascn,
		CardUUID:       ch.CardUUID,
		CardholderUUID: ch.CardholderUUID,
		Expiry:         ch.Expiry,
	}.Signed(signer.cert, signer.signer, pki.HashFor(signer.cert))
	if err != nil {
		return fmt.Errorf("ca: sign chuid: %w", err)
	}
	if out.CHUIDDER, err = chuid.MarshalBinary(); err != nil {
		return err
	}

	cccID := make([]byte, 21)
	copy(cccID, []byte{0xA0, 0x00, 0x00, 0x01, 0x16, 0xFF, 0x02})
	_, _ = rand.Read(cccID[7:])
	ccc := piv.CapabilityContainer{
		CardIdentifier:   cccID,
		ContainerVersion: []byte{0x21},
		GrammarVersion:   []byte{0x21},
		PKCS15:           []byte{0x00},
		DataModel:        piv.DataModelPIV,
	}
	if out.CCCDER, err = ccc.MarshalBinary(); err != nil {
		return err
	}

	disc := piv.Discovery{
		AID:            []byte{0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00},
		ApplicationPIN: true,
	}
	if out.DiscoveryDER, err = disc.MarshalBinary(); err != nil {
		return err
	}
	if out.PrintedInfoDER, err = ch.Printed.MarshalBinary(); err != nil {
		return err
	}

	if tok.IncludeFacial != 0 && len(holder.FacialImage) > 0 {
		out.FacialImageDER, err = buildFacialImageDER(holder.FacialImage, maxObjSize, card.MaxObjectSize, &chuid, signer, now)
		if err != nil {
			return err
		}
	}
	if tok.IncludeFingerprints != 0 && len(holder.Fingerprints) > 0 {
		fp, err := pki.BuildFingerprints(holder.Fingerprints, &chuid, signer.cert, signer.signer, now)
		if err != nil {
			return fmt.Errorf("ca: build fingerprints: %w", err)
		}
		if out.FingerprintsDER, err = fp.MarshalBinary(); err != nil {
			return err
		}
	}
	return nil
}

func buildFacialImageDER(raw []byte, maxObjSize int32, cardMax int64, chuid *piv.CHUID, signer *loadedAuthority, now time.Time) ([]byte, error) {
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("ca: decode facial image: %w", err)
	}
	budget := int(maxObjSize)
	if budget <= 0 {
		budget = int(cardMax)
	}
	if budget <= 0 {
		budget = 12810 // SP 800-73-5 default facial image container budget
	}
	face, _, err := pki.BuildFacialImage(img, pki.FacialJPEG2000, budget, chuid, signer.cert, signer.signer, now)
	if err != nil {
		return nil, fmt.Errorf("ca: build facial image: %w", err)
	}
	return face.MarshalBinary()
}

func buildCVC(smSPKIDER, cardUUID []byte, signer *loadedAuthority) ([]byte, error) {
	smPubAny, err := x509.ParsePKIXPublicKey(smSPKIDER)
	if err != nil {
		return nil, fmt.Errorf("ca: parse SM SPKI: %w", err)
	}
	ecPub, ok := smPubAny.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("ca: secure messaging public key must be EC")
	}
	ecdhPub, err := ecPub.ECDH()
	if err != nil {
		return nil, fmt.Errorf("ca: convert SM key to ECDH: %w", err)
	}
	var issuerID [8]byte
	copy(issuerID[:], signer.cert.SubjectKeyId)
	cvc, err := piv.NewCVC(&piv.CVC{
		IssuerID:  issuerID,
		SubjectID: slices.Clone(cardUUID),
		PublicKey: ecdhPub,
		Role:      piv.CVCRoleCard,
	}, signer.signer)
	if err != nil {
		return nil, fmt.Errorf("ca: sign CVC: %w", err)
	}
	return cvc.MarshalBinary()
}

// CompleteEnrollment signs the Security Object (EF.SO) over the raw PIV data
// objects read back from the card, marks the card active, and consumes the token.
func (e *Engine) CompleteEnrollment(ctx context.Context, secret string, objects map[uint32][]byte) (_ []byte, _ sqlcgen.Card, retErr error) {
	ctx, span := telemetry.StartSpan(ctx, "ca.complete_enrollment")
	defer func() {
		if retErr != nil {
			telemetry.RecordEnrollmentCompleted(ctx, "error")
		} else {
			telemetry.RecordEnrollmentCompleted(ctx, "success")
		}
		span.End()
	}()

	tok, err := e.lookupEnrollmentToken(ctx, secret)
	if err != nil {
		return nil, sqlcgen.Card{}, err
	}
	if !tok.IssuedAt.Valid {
		return nil, sqlcgen.Card{}, ErrInvalidToken
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.requireUnlockedLocked(); err != nil {
		return nil, sqlcgen.Card{}, err
	}
	signer := e.authorities[e.cfg.ContentSigning]
	if signer == nil || signer.signer == nil || signer.cert == nil {
		return nil, sqlcgen.Card{}, errors.New("ca: content signing authority is not available")
	}

	byTag := make(map[tlv.Tag][]byte, len(objects))
	for k, v := range objects {
		byTag[tlv.Tag(k)] = v
	}
	so, err := piv.NewSecurityObject(byTag, signer.cert, signer.signer, pki.HashFor(signer.cert))
	if err != nil {
		return nil, sqlcgen.Card{}, fmt.Errorf("ca: sign security object: %w", err)
	}
	soDER, err := so.MarshalBinary()
	if err != nil {
		return nil, sqlcgen.Card{}, err
	}

	var chuidDER, cvcDER []byte
	if pend := e.pending[tok.CardUuid]; pend != nil {
		chuidDER = pend.chuidDER
		cvcDER = pend.cvcDER
		delete(e.pending, tok.CardUuid)
	}

	nowStr := e.now().Format(time.RFC3339)
	if err := e.q.UpdateCardActivated(ctx, sqlcgen.UpdateCardActivatedParams{
		IssuedAt:          sql.NullString{String: nowStr, Valid: true},
		ChuidDer:          chuidDER,
		CvcDer:            cvcDER,
		SecurityObjectDer: soDER,
		UpdatedAt:         nowStr,
		CardUuid:          tok.CardUuid,
	}); err != nil {
		return nil, sqlcgen.Card{}, err
	}
	if err := e.q.MarkEnrollmentTokenUsed(ctx, sqlcgen.MarkEnrollmentTokenUsedParams{
		UsedAt: sql.NullString{String: nowStr, Valid: true},
		ID:     tok.ID,
	}); err != nil {
		return nil, sqlcgen.Card{}, err
	}
	card, err := e.q.GetCard(ctx, tok.CardUuid)
	if err != nil {
		return nil, sqlcgen.Card{}, err
	}
	e.auditLocked(ctx, "enrollment:"+tok.ID[:8], "enrollment.complete", "card", card.CardUuid, fmt.Sprintf("objects=%d", len(objects)))
	return soDER, card, nil
}

// RecoverKey decrypts an escrowed 9D key and returns its certificate and PKCS#8 DER.
func (e *Engine) RecoverKey(ctx context.Context, keyID, passphrase, actor string) (rec sqlcgen.EscrowedKey, certDER, privDER []byte, err error) {
	rec, err = e.q.GetEscrowedKey(ctx, keyID)
	if err != nil {
		return sqlcgen.EscrowedKey{}, nil, nil, ErrNotFound
	}
	certRow, err := e.q.GetCertificate(ctx, rec.CertSerial)
	if err != nil {
		return sqlcgen.EscrowedKey{}, nil, nil, ErrNotFound
	}
	cert, err := parseCertPEM(certRow.CertPem)
	if err != nil {
		return sqlcgen.EscrowedKey{}, nil, nil, err
	}
	var key crypto.Signer
	if passphrase != "" {
		pw := []byte(passphrase)
		defer clear(pw)
		key, err = e.ks.UnwrapWith([]byte(rec.WrappedKeyPem), pw)
	} else {
		key, err = e.ks.Unwrap([]byte(rec.WrappedKeyPem))
	}
	if err != nil {
		return sqlcgen.EscrowedKey{}, nil, nil, err
	}
	privDER, err = x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return sqlcgen.EscrowedKey{}, nil, nil, err
	}
	_ = e.q.MarkEscrowedKeyRecovered(ctx, sqlcgen.MarkEscrowedKeyRecoveredParams{
		RecoveredAt: sql.NullString{String: e.now().Format(time.RFC3339), Valid: true},
		ID:          rec.ID,
	})
	e.audit(ctx, actor, "key.recover", "escrowed_key", rec.ID, "card="+rec.CardUuid+" serial="+rec.CertSerial)
	return rec, cert.Raw, privDER, nil
}

func buildPKICardholder(cfg *pki.Config, card *sqlcgen.Card, holder *sqlcgen.Cardholder) (*pki.Cardholder, error) {
	exp, err := time.Parse(time.RFC3339, card.ExpiresAt)
	if err != nil {
		return nil, err
	}
	fascnBytes, err := hex.DecodeString(card.FascnHex)
	if err != nil {
		return nil, err
	}
	fascn, err := piv.ParseFASCN(fascnBytes)
	if err != nil {
		return nil, err
	}
	cf := &pki.CardholderFile{
		Name:           holder.Name,
		Email:          holder.Email,
		UPN:            holder.Upn,
		CardUUID:       card.CardUuid,
		CardholderUUID: holder.CardholderUuid,
		Expiry:         exp.UTC().Format(time.DateOnly),
	}
	cf.FASCN.CredentialNumber = fascn.CredentialNumber
	cf.Printed.EmployeeAffiliation = holder.EmployeeAffiliation
	cf.Printed.OrganizationAffiliation1 = holder.OrgAffiliation1
	cf.Printed.OrganizationAffiliation2 = holder.OrgAffiliation2
	cf.Printed.AgencyCardSerialNumber = holder.AgencySerial
	return cfg.NewCardholder(cf, exp.Add(-24*time.Hour))
}
