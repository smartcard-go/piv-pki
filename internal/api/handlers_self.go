package api

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	connect "connectrpc.com/connect/v2"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

func (s *Server) lookupCallerCardholder(ctx context.Context) (sqlcgen.Cardholder, error) {
	ra := authFromCtx(ctx)
	email := strings.TrimPrefix(ra.subject, "oidc:")
	email = strings.TrimSpace(email)
	if email == "" || !strings.Contains(email, "@") {
		return sqlcgen.Cardholder{}, connect.NewError(connect.CodeNotFound, "no cardholder profile linked to subject "+ra.subject)
	}
	ch, err := s.ca.Queries().GetCardholderByEmail(ctx, email)
	if errors.Is(err, sql.ErrNoRows) {
		return sqlcgen.Cardholder{}, connect.NewError(connect.CodeNotFound, "no cardholder profile found for "+email)
	}
	if err != nil {
		return sqlcgen.Cardholder{}, toConnectErr(err)
	}
	return ch, nil
}

// GetMyProfile returns the logged-in user's own cardholder profile, PIV cards, and certificates.
func (s *Server) GetMyProfile(ctx context.Context, _ *v1.Empty) (*v1.SelfProfileResponse, error) {
	ch, err := s.lookupCallerCardholder(ctx)
	if err != nil {
		return nil, err
	}
	cards, err := s.ca.Queries().ListCardsByCardholder(ctx, ch.ID)
	if err != nil {
		return nil, toConnectErr(err)
	}
	certs, err := s.ca.Queries().ListCertificatesByCardholder(ctx, ch.ID)
	if err != nil {
		return nil, toConnectErr(err)
	}
	protoCards := make([]*v1.Card, 0, len(cards))
	for i := range cards {
		protoCards = append(protoCards, toProtoCard(&cards[i], ch.Name))
	}
	protoCerts := make([]*v1.Certificate, 0, len(certs))
	for i := range certs {
		protoCerts = append(protoCerts, toProtoCert(&certs[i]))
	}
	return &v1.SelfProfileResponse{
		Cardholder:   toProtoCardholder(&ch, false),
		Cards:        protoCards,
		Certificates: protoCerts,
	}, nil
}

// RequestMyRenewal creates a short-lived one-time enrollment token for one of the caller's own cards.
func (s *Server) RequestMyRenewal(ctx context.Context, req *v1.RequestMyRenewalRequest) (*v1.CreateEnrollmentTokenResponse, error) {
	ch, err := s.lookupCallerCardholder(ctx)
	if err != nil {
		return nil, err
	}
	card, err := s.ca.Queries().GetCard(ctx, req.GetCardUuid())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, connect.NewError(connect.CodeNotFound, "card not found")
	}
	if err != nil {
		return nil, toConnectErr(err)
	}
	if card.CardholderID != ch.ID {
		return nil, connect.NewError(connect.CodePermissionDenied, "card does not belong to the signed-in cardholder")
	}
	slots := req.GetSlots()
	if len(slots) == 0 {
		slots = []string{"9A", "9C", "9D", "9E"}
	}
	tok, secret, err := s.ca.CreateEnrollmentToken(ctx, ca.CreateEnrollmentTokenParams{
		CardUUID:   card.CardUuid,
		Slots:      slots,
		Escrow9D:   true,
		TTLMinutes: 60,
		Actor:      authFromCtx(ctx).subject,
	})
	if err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.CreateEnrollmentTokenResponse{
		Token:  toProtoEnrollToken(&tok),
		Secret: secret,
	}, nil
}
