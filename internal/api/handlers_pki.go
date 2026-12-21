package api

import (
	"context"
	"time"

	connect "connectrpc.com/connect/v2"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/notify"
	"github.com/smartcard-go/piv-pki/internal/num"
)

// ---------------------------------------------------------------------------
// PKIService
// ---------------------------------------------------------------------------

func (s *Server) GetDashboard(ctx context.Context, _ *v1.Empty) (*v1.DashboardResponse, error) {
	d, err := s.ca.GetDashboard(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	logs := make([]*v1.AuditLog, 0, len(d.RecentAudit))
	for i := range d.RecentAudit {
		logs = append(logs, toProtoAudit(&d.RecentAudit[i]))
	}
	return &v1.DashboardResponse{
		Initialized:       d.Initialized,
		Unlocked:          d.Unlocked,
		Organization:      d.Organization,
		Profile:           d.Profile,
		AuthoritiesCount:  d.Counts.AuthoritiesCount,
		CardholdersCount:  d.Counts.CardholdersCount,
		CardsCount:        d.Counts.CardsCount,
		ActiveCardsCount:  d.Counts.ActiveCardsCount,
		CertificatesCount: d.Counts.CertificatesCount,
		RevokedCount:      d.Counts.RevokedCount,
		ExpiringSoonCount: d.Counts.ExpiringSoonCount,
		EscrowedKeysCount: d.Counts.EscrowedKeysCount,
		RecentAudit:       logs,
	}, nil
}

func (s *Server) GetConfig(_ context.Context, _ *v1.Empty) (*v1.PKIConfig, error) {
	cfg, err := s.ca.Config()
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoConfig(cfg), nil
}

func (s *Server) InitPKI(ctx context.Context, req *v1.InitPKIRequest) (*v1.InitPKIResponse, error) {
	cfg, auths, csrPEM, err := s.ca.InitPKI(ctx, &ca.InitParams{
		Profile:            req.GetProfile(),
		Organization:       req.GetOrganization(),
		Country:            req.GetCountry(),
		BaseURL:            req.GetBaseUrl(),
		PolicyArc:          req.GetPolicyArc(),
		AgencyCode:         req.GetAgencyCode(),
		SystemCode:         req.GetSystemCode(),
		Passphrase:         req.GetPassphrase(),
		OfflineRootCertPEM: req.GetOfflineRootCertPem(),
		Actor:              authFromCtx(ctx).subject,
	})
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.Authority, 0, len(auths))
	for i := range auths {
		out = append(out, toProtoAuthority(&auths[i]))
	}
	return &v1.InitPKIResponse{
		Config:        toProtoConfig(cfg),
		Authorities:   out,
		IssuingCsrPem: csrPEM,
	}, nil
}

func (s *Server) ListAuthorities(ctx context.Context, _ *v1.Empty) (*v1.ListAuthoritiesResponse, error) {
	rows, err := s.ca.ListAuthorities(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.Authority, 0, len(rows))
	for i := range rows {
		out = append(out, toProtoAuthority(&rows[i]))
	}
	return &v1.ListAuthoritiesResponse{Authorities: out}, nil
}

func (s *Server) CreateIssuingCA(ctx context.Context, req *v1.CreateIssuingCARequest) (*v1.Authority, error) {
	a, err := s.ca.CreateIssuingCA(ctx, req.GetName(), req.GetRootName(), req.GetAlgorithm(), req.GetMakeDefault(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoAuthority(&a), nil
}

func (s *Server) RotateOCSPResponder(ctx context.Context, req *v1.RotateOCSPRequest) (*v1.Authority, error) {
	a, err := s.ca.RotateOCSPResponder(ctx, req.GetIssuerName(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoAuthority(&a), nil
}

func (s *Server) RegenerateCRLs(ctx context.Context, _ *v1.Empty) (*v1.Empty, error) {
	if err := s.ca.RegenerateCRLs(ctx, authFromCtx(ctx).subject); err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.Empty{}, nil
}

func (s *Server) ListCRLs(ctx context.Context, _ *v1.Empty) (*v1.ListCRLsResponse, error) {
	rows, err := s.ca.ListCRLs(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.CRLInfo, 0, len(rows))
	for i := range rows {
		c := &rows[i]
		out = append(out, &v1.CRLInfo{
			Issuer:     c.Issuer,
			CrlNumber:  c.CrlNumber,
			IsDelta:    c.IsDelta != 0,
			ThisUpdate: c.ThisUpdate,
			NextUpdate: c.NextUpdate,
			SizeBytes:  num.ClampInt32(len(c.Der)),
		})
	}
	return &v1.ListCRLsResponse{Crls: out}, nil
}

func (s *Server) SignOfflineCSR(ctx context.Context, req *v1.SignOfflineCSRRequest) (*v1.SignOfflineCSRResponse, error) {
	pemStr, serial, err := s.ca.SignOfflineCSR(ctx, req.GetCsrPem(), req.GetRole(), req.GetValidityDays(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.SignOfflineCSRResponse{CertPem: pemStr, Serial: serial}, nil
}

func (s *Server) ImportIssuingCert(ctx context.Context, req *v1.ImportIssuingCertRequest) (*v1.ImportIssuingCertResponse, error) {
	issuing, created, err := s.ca.ImportIssuingCert(ctx, req.GetName(), req.GetCertPem(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.Authority, 0, len(created))
	for i := range created {
		out = append(out, toProtoAuthority(&created[i]))
	}
	return &v1.ImportIssuingCertResponse{
		Issuing:     toProtoAuthority(&issuing),
		Authorities: out,
	}, nil
}

func (s *Server) SetAttestationRoots(ctx context.Context, req *v1.SetAttestationRootsRequest) (*v1.PKIConfig, error) {
	cfg, err := s.ca.SetAttestationRoots(ctx, req.GetRootsPem(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoConfig(cfg), nil
}

func (s *Server) ExportBundle(ctx context.Context, req *v1.ExportBundleRequest) (*v1.ExportBundleResponse, error) {
	data, filename, ct, err := s.ca.ExportBundle(ctx, req.GetCaName(), req.GetFormat())
	if err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.ExportBundleResponse{Data: data, Filename: filename, ContentType: ct}, nil
}

func (s *Server) ListACMEEABKeys(ctx context.Context, _ *v1.Empty) (*v1.ListACMEEABKeysResponse, error) {
	rows, err := s.ca.Queries().ListACMEEABKeys(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.ACMEEABKey, 0, len(rows))
	for i := range rows {
		out = append(out, toProtoACMEEABKey(&rows[i]))
	}
	return &v1.ListACMEEABKeysResponse{Keys: out}, nil
}

func (s *Server) CreateACMEEABKey(ctx context.Context, req *v1.CreateACMEEABKeyRequest) (*v1.CreateACMEEABKeyResponse, error) {
	rec, hmacKey, err := s.ca.CreateACMEEABKey(ctx, req.GetName(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.CreateACMEEABKeyResponse{
		Key:     toProtoACMEEABKey(&rec),
		HmacKey: hmacKey,
	}, nil
}

func (s *Server) RevokeACMEEABKey(ctx context.Context, req *v1.IDRequest) (*v1.Empty, error) {
	if err := s.ca.RevokeACMEEABKey(ctx, req.GetId(), authFromCtx(ctx).subject); err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.Empty{}, nil
}

func (s *Server) SendTestNotification(ctx context.Context, _ *v1.Empty) (*v1.Empty, error) {
	if s.opts.Notify == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "no notification channels configured (set --alert-webhook, --alert-slack-webhook, or --alert-slack-token)")
	}
	ev := &notify.Event{
		Source:   "piv-pki",
		Title:    "piv-pki: Test Notification",
		Summary:  "Test alert triggered by " + authFromCtx(ctx).subject,
		Severity: "info",
		SentAt:   time.Now().UTC(),
		Count:    1,
	}
	if err := s.opts.Notify(ctx, ev); err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err.Error())
	}
	return &v1.Empty{}, nil
}
