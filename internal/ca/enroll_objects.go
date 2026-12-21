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
	"time"

	"github.com/smartcard-go/piv"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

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
