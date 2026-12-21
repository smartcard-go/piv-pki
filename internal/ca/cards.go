package ca

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

// CreateCardholder creates a new cardholder record with a fresh v4 UUID.
func (e *Engine) CreateCardholder(ctx context.Context, p *sqlcgen.InsertCardholderParams, actor string) (sqlcgen.Cardholder, error) {
	if strings.TrimSpace(p.Name) == "" {
		return sqlcgen.Cardholder{}, errors.New("ca: name is required")
	}
	now := e.now().Format(time.RFC3339)
	p.ID = uuid.NewV4().String()
	p.CardholderUuid = uuid.NewV4().String()
	p.CreatedAt = now
	p.UpdatedAt = now
	if err := e.q.InsertCardholder(ctx, *p); err != nil {
		return sqlcgen.Cardholder{}, err
	}
	e.audit(ctx, actor, "cardholder.create", "cardholder", p.ID, p.Name)
	return e.q.GetCardholder(ctx, p.ID)
}

// UpdateCardholder updates mutable cardholder attributes.
func (e *Engine) UpdateCardholder(ctx context.Context, p *sqlcgen.UpdateCardholderParams, actor string) (sqlcgen.Cardholder, error) {
	if strings.TrimSpace(p.Name) == "" {
		return sqlcgen.Cardholder{}, errors.New("ca: name is required")
	}
	p.UpdatedAt = e.now().Format(time.RFC3339)
	if err := e.q.UpdateCardholder(ctx, *p); err != nil {
		return sqlcgen.Cardholder{}, err
	}
	e.audit(ctx, actor, "cardholder.update", "cardholder", p.ID, p.Name)
	return e.q.GetCardholder(ctx, p.ID)
}

// SetFacialImage stores a portrait image (JPEG/PNG/JP2) for a cardholder.
func (e *Engine) SetFacialImage(ctx context.Context, id string, data []byte, mime, actor string) error {
	if len(data) > 10<<20 {
		return errors.New("ca: facial image exceeds 10 MiB limit")
	}
	if err := e.q.UpdateCardholderFacial(ctx, sqlcgen.UpdateCardholderFacialParams{
		FacialImage: data,
		FacialMime:  mime,
		UpdatedAt:   e.now().Format(time.RFC3339),
		ID:          id,
	}); err != nil {
		return err
	}
	e.audit(ctx, actor, "cardholder.set_facial", "cardholder", id, fmt.Sprintf("%d bytes", len(data)))
	return nil
}

// DeleteCardholder removes a cardholder record.
func (e *Engine) DeleteCardholder(ctx context.Context, id, actor string) error {
	if err := e.q.DeleteCardholder(ctx, id); err != nil {
		return err
	}
	e.audit(ctx, actor, "cardholder.delete", "cardholder", id, "")
	return nil
}

// CreateCard allocates a pending PIV card with a fresh CardUUID and FASC-N.
func (e *Engine) CreateCard(ctx context.Context, cardholderID, label string, validityDays, maxObjSize int32, actor string) (sqlcgen.Card, error) {
	cfg, err := e.Config()
	if err != nil {
		return sqlcgen.Card{}, err
	}
	holder, err := e.q.GetCardholder(ctx, cardholderID)
	if err != nil {
		return sqlcgen.Card{}, ErrNotFound
	}
	now := e.now()
	days := cfg.Validity.Card
	if validityDays > 0 {
		days = int(validityDays)
	}
	if days > 6*365 {
		days = 6 * 365
	}
	cardUUID := uuid.NewV4()
	cf := &pki.CardholderFile{
		Name:           holder.Name,
		Email:          holder.Email,
		UPN:            holder.Upn,
		CardUUID:       cardUUID.String(),
		CardholderUUID: holder.CardholderUuid,
		Expiry:         now.AddDate(0, 0, days).Format(time.DateOnly),
	}
	if cfg.Profile == pki.ProfilePIV {
		var b [4]byte
		_, _ = rand.Read(b[:])
		n := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) % 1_000_000
		cf.FASCN.CredentialNumber = fmt.Sprintf("%06d", n)
	}
	ch, err := cfg.NewCardholder(cf, now)
	if err != nil {
		return sqlcgen.Card{}, err
	}
	fascnBytes, err := ch.FASCN.MarshalBinary()
	if err != nil {
		return sqlcgen.Card{}, err
	}
	nowStr := now.Format(time.RFC3339)
	params := sqlcgen.InsertCardParams{
		CardUuid:      cardUUID.String(),
		CardholderID:  holder.ID,
		FascnHex:      hex.EncodeToString(fascnBytes),
		Label:         strings.TrimSpace(label),
		Status:        "pending",
		ExpiresAt:     ch.Expiry.Format(time.RFC3339),
		MaxObjectSize: int64(maxObjSize),
		CreatedAt:     nowStr,
		UpdatedAt:     nowStr,
	}
	if err := e.q.InsertCard(ctx, params); err != nil {
		return sqlcgen.Card{}, err
	}
	e.audit(ctx, actor, "card.create", "card", params.CardUuid, "holder="+holder.Name)
	return e.q.GetCard(ctx, params.CardUuid)
}

// RevokeCard revokes a card and all its active certificates, then regenerates CRLs.
func (e *Engine) RevokeCard(ctx context.Context, cardUUID string, reason int32, actor string) error {
	now := e.now()
	nowStr := now.Format(time.RFC3339)
	if err := e.q.RevokeCertificatesByCard(ctx, sqlcgen.RevokeCertificatesByCardParams{
		RevokedAt:        sql.NullString{String: nowStr, Valid: true},
		RevocationReason: sql.NullInt64{Int64: int64(reason), Valid: true},
		CardUuid:         cardUUID,
	}); err != nil {
		return err
	}
	if err := e.q.UpdateCardStatus(ctx, sqlcgen.UpdateCardStatusParams{
		Status:    "revoked",
		UpdatedAt: nowStr,
		CardUuid:  cardUUID,
	}); err != nil {
		return err
	}
	e.mu.Lock()
	if e.unlocked {
		_ = e.regenerateAllCRLsLocked(ctx, now)
	}
	e.mu.Unlock()
	e.audit(ctx, actor, "card.revoke", "card", cardUUID, fmt.Sprintf("reason=%d", reason))
	return nil
}

// DeleteCard revokes any remaining active certificates for the card, updates
// CRLs, and then deletes the card record.
func (e *Engine) DeleteCard(ctx context.Context, cardUUID, actor string) error {
	now := e.now()
	nowStr := now.Format(time.RFC3339)
	if err := e.q.RevokeCertificatesByCard(ctx, sqlcgen.RevokeCertificatesByCardParams{
		RevokedAt:        sql.NullString{String: nowStr, Valid: true},
		RevocationReason: sql.NullInt64{Int64: int64(pki.ReasonCessationOfOperation), Valid: true},
		CardUuid:         cardUUID,
	}); err != nil {
		return err
	}
	e.mu.Lock()
	if e.unlocked {
		_ = e.regenerateAllCRLsLocked(ctx, now)
	}
	e.mu.Unlock()
	if err := e.q.DeleteCard(ctx, cardUUID); err != nil {
		return err
	}
	e.audit(ctx, actor, "card.delete", "card", cardUUID, "")
	return nil
}
