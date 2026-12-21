package api

import (
	"context"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

// ---------------------------------------------------------------------------
// CardholderService
// ---------------------------------------------------------------------------

func (s *Server) ListCardholders(ctx context.Context, _ *v1.Empty) (*v1.ListCardholdersResponse, error) {
	rows, err := s.ca.Queries().ListCardholders(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.Cardholder, 0, len(rows))
	for i := range rows {
		out = append(out, toProtoCardholder(&rows[i], false))
	}
	return &v1.ListCardholdersResponse{Cardholders: out}, nil
}

func (s *Server) GetCardholder(ctx context.Context, req *v1.IDRequest) (*v1.Cardholder, error) {
	r, err := s.ca.Queries().GetCardholder(ctx, req.GetId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoCardholder(&r, true), nil
}

func (s *Server) CreateCardholder(ctx context.Context, req *v1.CreateCardholderRequest) (*v1.Cardholder, error) {
	r, err := s.ca.CreateCardholder(ctx, &sqlcgen.InsertCardholderParams{
		Name:                req.GetName(),
		Email:               req.GetEmail(),
		Upn:                 req.GetUpn(),
		EmployeeAffiliation: req.GetEmployeeAffiliation(),
		OrgAffiliation1:     req.GetOrgAffiliation_1(),
		OrgAffiliation2:     req.GetOrgAffiliation_2(),
		AgencySerial:        req.GetAgencySerial(),
	}, authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoCardholder(&r, false), nil
}

func (s *Server) UpdateCardholder(ctx context.Context, req *v1.UpdateCardholderRequest) (*v1.Cardholder, error) {
	r, err := s.ca.UpdateCardholder(ctx, &sqlcgen.UpdateCardholderParams{
		ID:                  req.GetId(),
		Name:                req.GetName(),
		Email:               req.GetEmail(),
		Upn:                 req.GetUpn(),
		EmployeeAffiliation: req.GetEmployeeAffiliation(),
		OrgAffiliation1:     req.GetOrgAffiliation_1(),
		OrgAffiliation2:     req.GetOrgAffiliation_2(),
		AgencySerial:        req.GetAgencySerial(),
	}, authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoCardholder(&r, false), nil
}

func (s *Server) DeleteCardholder(ctx context.Context, req *v1.IDRequest) (*v1.Empty, error) {
	if err := s.ca.DeleteCardholder(ctx, req.GetId(), authFromCtx(ctx).subject); err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.Empty{}, nil
}

func (s *Server) SetFacialImage(ctx context.Context, req *v1.SetFacialImageRequest) (*v1.Empty, error) {
	if err := s.ca.SetFacialImage(ctx, req.GetCardholderId(), req.GetData(), req.GetMime(), authFromCtx(ctx).subject); err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.Empty{}, nil
}

// ---------------------------------------------------------------------------
// CardService
// ---------------------------------------------------------------------------

func (s *Server) ListCards(ctx context.Context, req *v1.ListCardsRequest) (*v1.ListCardsResponse, error) {
	var rows []sqlcgen.Card
	var err error
	if req.GetCardholderId() != "" {
		rows, err = s.ca.Queries().ListCardsByCardholder(ctx, req.GetCardholderId())
	} else {
		rows, err = s.ca.Queries().ListCards(ctx)
	}
	if err != nil {
		return nil, toConnectErr(err)
	}
	names := map[string]string{}
	if holders, err := s.ca.Queries().ListCardholders(ctx); err == nil {
		for i := range holders {
			names[holders[i].ID] = holders[i].Name
		}
	}
	out := make([]*v1.Card, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		out = append(out, toProtoCard(r, names[r.CardholderID]))
	}
	return &v1.ListCardsResponse{Cards: out}, nil
}

func (s *Server) GetCard(ctx context.Context, req *v1.CardUUIDRequest) (*v1.CardDetail, error) {
	c, err := s.ca.Queries().GetCard(ctx, req.GetCardUuid())
	if err != nil {
		return nil, toConnectErr(err)
	}
	h, err := s.ca.Queries().GetCardholder(ctx, c.CardholderID)
	if err != nil {
		return nil, toConnectErr(err)
	}
	certs, err := s.ca.Queries().ListCertificatesByCard(ctx, c.CardUuid)
	if err != nil {
		return nil, toConnectErr(err)
	}
	keys, err := s.ca.Queries().ListEscrowedKeysByCardholder(ctx, h.ID)
	if err != nil {
		return nil, toConnectErr(err)
	}
	pCerts := make([]*v1.Certificate, 0, len(certs))
	for i := range certs {
		pCerts = append(pCerts, toProtoCert(&certs[i]))
	}
	pKeys := make([]*v1.EscrowedKey, 0)
	for i := range keys {
		if keys[i].CardUuid == c.CardUuid {
			pKeys = append(pKeys, toProtoEscrowedKey(&keys[i]))
		}
	}
	return &v1.CardDetail{
		Card:         toProtoCard(&c, h.Name),
		Cardholder:   toProtoCardholder(&h, true),
		Certificates: pCerts,
		EscrowedKeys: pKeys,
	}, nil
}

func (s *Server) CreateCard(ctx context.Context, req *v1.CreateCardRequest) (*v1.Card, error) {
	c, err := s.ca.CreateCard(ctx, req.GetCardholderId(), req.GetLabel(), req.GetValidityDays(), req.GetMaxObjectSize(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	h, _ := s.ca.Queries().GetCardholder(ctx, c.CardholderID)
	return toProtoCard(&c, h.Name), nil
}

func (s *Server) RevokeCard(ctx context.Context, req *v1.RevokeCardRequest) (*v1.Empty, error) {
	if err := s.ca.RevokeCard(ctx, req.GetCardUuid(), req.GetReason(), authFromCtx(ctx).subject); err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.Empty{}, nil
}

func (s *Server) DeleteCard(ctx context.Context, req *v1.CardUUIDRequest) (*v1.Empty, error) {
	if err := s.ca.DeleteCard(ctx, req.GetCardUuid(), authFromCtx(ctx).subject); err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.Empty{}, nil
}

func (s *Server) CreateEnrollmentToken(ctx context.Context, req *v1.CreateEnrollmentTokenRequest) (*v1.CreateEnrollmentTokenResponse, error) {
	tok, secret, err := s.ca.CreateEnrollmentToken(ctx, ca.CreateEnrollmentTokenParams{
		CardUUID:            req.GetCardUuid(),
		Slots:               req.GetSlots(),
		Escrow9D:            req.GetEscrow_9D(),
		IssueCVC:            req.GetIssueCvc(),
		IncludeFacial:       req.GetIncludeFacial(),
		IncludeFingerprints: req.GetIncludeFingerprints(),
		RequireAttestation:  req.GetRequireAttestation(),
		TTLMinutes:          req.GetTtlMinutes(),
		Actor:               authFromCtx(ctx).subject,
	})
	if err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.CreateEnrollmentTokenResponse{Token: toProtoEnrollToken(&tok), Secret: secret}, nil
}

func (s *Server) ListEnrollmentTokens(ctx context.Context, _ *v1.Empty) (*v1.ListEnrollmentTokensResponse, error) {
	rows, err := s.ca.Queries().ListEnrollmentTokens(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.EnrollmentToken, 0, len(rows))
	for i := range rows {
		out = append(out, toProtoEnrollToken(&rows[i]))
	}
	return &v1.ListEnrollmentTokensResponse{Tokens: out}, nil
}

func (s *Server) RevokeEnrollmentToken(ctx context.Context, req *v1.IDRequest) (*v1.Empty, error) {
	if err := s.ca.RevokeEnrollmentToken(ctx, req.GetId(), authFromCtx(ctx).subject); err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.Empty{}, nil
}

func (s *Server) ListEscrowedKeys(ctx context.Context, req *v1.ListEscrowedKeysRequest) (*v1.ListEscrowedKeysResponse, error) {
	var rows []sqlcgen.EscrowedKey
	var err error
	if req.GetCardholderId() != "" {
		rows, err = s.ca.Queries().ListEscrowedKeysByCardholder(ctx, req.GetCardholderId())
	} else {
		rows, err = s.ca.Queries().ListEscrowedKeys(ctx)
	}
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.EscrowedKey, 0, len(rows))
	for i := range rows {
		if req.GetCardUuid() != "" && rows[i].CardUuid != req.GetCardUuid() {
			continue
		}
		out = append(out, toProtoEscrowedKey(&rows[i]))
	}
	return &v1.ListEscrowedKeysResponse{Keys: out}, nil
}

// ---------------------------------------------------------------------------
// EnrollmentService
// ---------------------------------------------------------------------------

func (s *Server) GetEnrollment(ctx context.Context, req *v1.EnrollmentTokenRequest) (*v1.EnrollmentPlan, error) {
	plan, err := s.ca.GetEnrollment(ctx, req.GetToken())
	if err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.EnrollmentPlan{
		Card:                toProtoCard(&plan.Card, plan.Cardholder.Name),
		Cardholder:          toProtoCardholder(&plan.Cardholder, false),
		Slots:               plan.Slots,
		Escrow_9D:           plan.Token.Escrow9d != 0,
		IssueCvc:            plan.Token.IssueCvc != 0,
		IncludeFacial:       plan.Token.IncludeFacial != 0,
		IncludeFingerprints: plan.Token.IncludeFingerprints != 0,
		RequireAttestation:  plan.Token.RequireAttestation != 0,
		KeyAlgorithm:        plan.KeyAlgorithm,
		MaxObjectSize:       plan.MaxObjectSize,
	}, nil
}

func (s *Server) SubmitPublicKeys(ctx context.Context, req *v1.SubmitPublicKeysRequest) (*v1.IssuedArtifacts, error) {
	inputs := make([]ca.SlotKeyInput, 0, len(req.GetKeys()))
	for _, k := range req.GetKeys() {
		inputs = append(inputs, ca.SlotKeyInput{
			Slot:                k.GetSlot(),
			SPKIDER:             k.GetSpkiDer(),
			AttestationDER:      k.GetAttestationDer(),
			AttestationChainDER: k.GetAttestationChainDer(),
		})
	}
	art, err := s.ca.SubmitPublicKeys(ctx, req.GetToken(), inputs, req.GetSmSpkiDer(), req.GetMaxObjectSize())
	if err != nil {
		return nil, toConnectErr(err)
	}
	slots := make([]*v1.IssuedSlot, 0, len(art.Slots))
	for _, sl := range art.Slots {
		slots = append(slots, &v1.IssuedSlot{
			Slot:               sl.Slot,
			CertDer:            sl.CertDER,
			Serial:             sl.Serial,
			PrivateKeyPkcs8Der: sl.PrivateKeyPKCS8DER,
		})
	}
	return &v1.IssuedArtifacts{
		Slots:           slots,
		ChuidDer:        art.CHUIDDER,
		CccDer:          art.CCCDER,
		DiscoveryDer:    art.DiscoveryDER,
		PrintedInfoDer:  art.PrintedInfoDER,
		FacialImageDer:  art.FacialImageDER,
		FingerprintsDer: art.FingerprintsDER,
		CvcDer:          art.CVCDER,
	}, nil
}

func (s *Server) CompleteEnrollment(ctx context.Context, req *v1.CompleteEnrollmentRequest) (*v1.CompleteEnrollmentResponse, error) {
	objs := make(map[uint32][]byte, len(req.GetObjects()))
	for _, o := range req.GetObjects() {
		objs[o.GetTag()] = o.GetData()
	}
	soDER, card, err := s.ca.CompleteEnrollment(ctx, req.GetToken(), objs)
	if err != nil {
		return nil, toConnectErr(err)
	}
	h, _ := s.ca.Queries().GetCardholder(ctx, card.CardholderID)
	return &v1.CompleteEnrollmentResponse{
		SecurityObjectDer: soDER,
		Card:              toProtoCard(&card, h.Name),
	}, nil
}

func (s *Server) RecoverKey(ctx context.Context, req *v1.RecoverKeyRequest) (*v1.RecoverKeyResponse, error) {
	rec, certDER, privDER, err := s.ca.RecoverKey(ctx, req.GetKeyId(), req.GetPassphrase(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	s.notifyEvent(ctx, "critical", "piv-pki: Escrowed key recovered", "Slot "+rec.Slot+" (cert serial "+rec.CertSerial+") recovered by "+authFromCtx(ctx).subject)
	return &v1.RecoverKeyResponse{
		Slot:               rec.Slot,
		CertSerial:         rec.CertSerial,
		CertDer:            certDER,
		PrivateKeyPkcs8Der: privDER,
	}, nil
}

func (s *Server) SetCardManagementKey(ctx context.Context, req *v1.SetCardManagementKeyRequest) (*v1.Empty, error) {
	if err := s.ca.SetCardManagementKey(ctx, req.GetCardUuid(), req.GetKeyHex(), authFromCtx(ctx).subject); err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.Empty{}, nil
}

func (s *Server) GetCardManagementKey(ctx context.Context, req *v1.CardUUIDRequest) (*v1.CardManagementKeyResponse, error) {
	keyHex, err := s.ca.GetCardManagementKey(ctx, req.GetCardUuid(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.CardManagementKeyResponse{
		CardUuid: req.GetCardUuid(),
		KeyHex:   keyHex,
	}, nil
}
