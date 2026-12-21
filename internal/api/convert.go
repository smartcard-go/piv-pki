package api

import (
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"strings"

	connect "connectrpc.com/connect/v2"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
	"github.com/smartcard-go/piv-pki/internal/num"
)

func toConnectErr(err error) error {
	switch {
	case errors.Is(err, ca.ErrNotFound), errors.Is(err, sql.ErrNoRows):
		return connect.NewError(connect.CodeNotFound, err.Error())
	case errors.Is(err, ca.ErrAlreadyInitialized):
		return connect.NewError(connect.CodeAlreadyExists, err.Error())
	case errors.Is(err, ca.ErrNotInitialized), errors.Is(err, ca.ErrLocked):
		return connect.NewError(connect.CodeFailedPrecondition, err.Error())
	case errors.Is(err, ca.ErrInvalidToken):
		return connect.NewError(connect.CodeUnauthenticated, err.Error())
	default:
		return connect.NewError(connect.CodeInvalidArgument, err.Error())
	}
}

func toProtoConfig(c *ca.Config) *v1.PKIConfig {
	ag, _ := strconv.ParseInt(c.FASCN.AgencyCode, 10, 32)
	sy, _ := strconv.ParseInt(c.FASCN.SystemCode, 10, 32)
	return &v1.PKIConfig{
		Profile:             c.Profile.String(),
		Organization:        c.Organization,
		Country:             c.Country,
		BaseUrl:             c.BaseURL,
		PolicyArc:           c.PolicyArc,
		AgencyCode:          int32(ag),
		SystemCode:          int32(sy),
		IssuingCa:           c.IssuingCA,
		ContentSigning:      c.ContentSigning,
		CardValidityDays:    num.ClampInt32(c.Validity.Card),
		CrlValidityDays:     num.ClampInt32(c.CRLValidityDays),
		AttestationRootsPem: slices.Clone(c.AttestationRootsPEM),
	}
}

func toProtoAuthority(a *sqlcgen.Authority) *v1.Authority {
	return &v1.Authority{
		Name:      a.Name,
		Role:      a.Role,
		Issuer:    a.Issuer,
		Algorithm: a.Algorithm,
		IsOffline: a.IsOffline != 0,
		Serial:    a.Serial,
		NotBefore: a.NotBefore,
		NotAfter:  a.NotAfter,
		CrlNumber: a.CrlNumber,
		RevokedAt: a.RevokedAt.String,
		CertPem:   a.CertPem,
		CreatedAt: a.CreatedAt,
	}
}

func toProtoCardholder(h *sqlcgen.Cardholder, includeImage bool) *v1.Cardholder {
	out := &v1.Cardholder{
		Id:                  h.ID,
		Name:                h.Name,
		Email:               h.Email,
		Upn:                 h.Upn,
		CardholderUuid:      h.CardholderUuid,
		EmployeeAffiliation: h.EmployeeAffiliation,
		OrgAffiliation_1:    h.OrgAffiliation1,
		OrgAffiliation_2:    h.OrgAffiliation2,
		AgencySerial:        h.AgencySerial,
		HasFacialImage:      len(h.FacialImage) > 0,
		FacialMime:          h.FacialMime,
		CreatedAt:           h.CreatedAt,
		UpdatedAt:           h.UpdatedAt,
	}
	if includeImage {
		out.FacialImage = h.FacialImage
	}
	return out
}

func toProtoCard(c *sqlcgen.Card, holderName string) *v1.Card {
	return &v1.Card{
		CardUuid:       c.CardUuid,
		CardholderId:   c.CardholderID,
		CardholderName: holderName,
		FascnHex:       c.FascnHex,
		Label:          c.Label,
		Status:         c.Status,
		IssuedAt:       c.IssuedAt.String,
		ExpiresAt:      c.ExpiresAt,
		MaxObjectSize:  num.ClampInt32(c.MaxObjectSize),
		HasCvc:         len(c.CvcDer) > 0,
		CreatedAt:      c.CreatedAt,
	}
}

func toProtoCert(c *sqlcgen.Certificate) *v1.Certificate {
	return &v1.Certificate{
		Serial:            c.Serial,
		Issuer:            c.Issuer,
		Kind:              c.Kind,
		Subject:           c.Subject,
		CardUuid:          c.CardUuid,
		CardholderId:      c.CardholderID,
		Sha256Fingerprint: c.Sha256Fingerprint,
		NotBefore:         c.NotBefore,
		NotAfter:          c.NotAfter,
		RevokedAt:         c.RevokedAt.String,
		RevocationReason:  num.ClampInt32(c.RevocationReason.Int64),
		CertPem:           c.CertPem,
		CreatedAt:         c.CreatedAt,
	}
}

func toProtoEscrowedKey(k *sqlcgen.EscrowedKey) *v1.EscrowedKey {
	return &v1.EscrowedKey{
		Id:           k.ID,
		CardUuid:     k.CardUuid,
		CardholderId: k.CardholderID,
		Slot:         k.Slot,
		CertSerial:   k.CertSerial,
		Algorithm:    k.Algorithm,
		CreatedAt:    k.CreatedAt,
		RecoveredAt:  k.RecoveredAt.String,
	}
}

func toProtoEnrollToken(t *sqlcgen.EnrollmentToken) *v1.EnrollmentToken {
	var slots []string
	if t.SlotsCsv != "" {
		slots = strings.Split(t.SlotsCsv, ",")
	}
	return &v1.EnrollmentToken{
		Id:                  t.ID,
		CardUuid:            t.CardUuid,
		Slots:               slots,
		Escrow_9D:           t.Escrow9d != 0,
		IssueCvc:            t.IssueCvc != 0,
		IncludeFacial:       t.IncludeFacial != 0,
		IncludeFingerprints: t.IncludeFingerprints != 0,
		RequireAttestation:  t.RequireAttestation != 0,
		ExpiresAt:           t.ExpiresAt,
		UsedAt:              t.UsedAt.String,
		RevokedAt:           t.RevokedAt.String,
		CreatedAt:           t.CreatedAt,
	}
}

func toProtoAPIToken(t *sqlcgen.ApiToken) *v1.APIToken {
	return &v1.APIToken{
		Id:         t.ID,
		Name:       t.Name,
		Prefix:     t.Prefix,
		LastUsedAt: t.LastUsedAt.String,
		ExpiresAt:  t.ExpiresAt.String,
		RevokedAt:  t.RevokedAt.String,
		CreatedAt:  t.CreatedAt,
	}
}

func toProtoAudit(l *sqlcgen.AuditLog) *v1.AuditLog {
	return &v1.AuditLog{
		Id:         l.ID,
		Actor:      l.Actor,
		Action:     l.Action,
		TargetType: l.TargetType,
		TargetId:   l.TargetID,
		Detail:     l.Detail,
		CreatedAt:  l.CreatedAt,
		EntryHash:  l.EntryHash,
	}
}

func toProtoACMEEABKey(k *sqlcgen.AcmeEabKey) *v1.ACMEEABKey {
	return &v1.ACMEEABKey{
		Kid:       k.Kid,
		Name:      k.Name,
		UsedAt:    k.UsedAt.String,
		RevokedAt: k.RevokedAt.String,
		CreatedAt: k.CreatedAt,
	}
}
