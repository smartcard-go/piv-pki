package api

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
	"uuid"

	connect "connectrpc.com/connect/v2"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
	"github.com/smartcard-go/piv-pki/internal/num"
	"github.com/smartcard-go/piv-pki/internal/telemetry"
)

// ---------------------------------------------------------------------------
// AuthService
// ---------------------------------------------------------------------------

func (s *Server) Status(ctx context.Context, _ *v1.Empty) (*v1.AuthStatusResponse, error) {
	configured, err := s.auth.IsConfigured(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	ra := authFromCtx(ctx)
	webauthnEnabled := s.opts.HasWebAuthnCredentials != nil && s.opts.HasWebAuthnCredentials(ctx)
	return &v1.AuthStatusResponse{
		AdminConfigured: configured,
		Authenticated:   ra.authenticated,
		Subject:         ra.subject,
		PkiInitialized:  s.ca.IsInitialized(),
		PkiUnlocked:     s.ca.IsUnlocked(),
		OidcEnabled:     s.opts.OIDCEnabled,
		OidcDisplayName: s.opts.OIDCDisplayName,
		Role:            ra.role,
		WebauthnEnabled: webauthnEnabled,
	}, nil
}

func (s *Server) Setup(ctx context.Context, req *v1.SetupRequest) (*v1.Empty, error) {
	if err := s.auth.SetPasswordIfUnconfigured(ctx, req.GetPassword()); err != nil {
		if errors.Is(err, auth.ErrAlreadyConfigured) {
			return nil, connect.NewError(connect.CodeAlreadyExists, err.Error())
		}
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error())
	}
	return &v1.Empty{}, nil
}

func (s *Server) Login(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
	ok, err := s.auth.VerifyPassword(ctx, req.GetPassword())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if !ok {
		telemetry.RecordAuthEvent(ctx, "password", "failure")
		return nil, connect.NewError(connect.CodeUnauthenticated, "invalid password")
	}
	tok, err := s.auth.CreateSession(ctx, "admin")
	if err != nil {
		return nil, toConnectErr(err)
	}
	telemetry.RecordAuthEvent(ctx, "password", "success")
	if ci, ok := connect.CallInfoForServerContext(ctx); ok {
		ra := authFromCtx(ctx)
		ci.ResponseHeader().Add("Set-Cookie", auth.SessionCookieHeader(tok, ra.secure, 86400))
	}
	// Session token is delivered strictly via the HttpOnly cookie (never in the body).
	return &v1.LoginResponse{Subject: "admin"}, nil
}

func (s *Server) Logout(ctx context.Context, _ *v1.Empty) (*v1.Empty, error) {
	ra := authFromCtx(ctx)
	_ = s.auth.DeleteSession(ctx, ra.sessionCookie)
	if ci, ok := connect.CallInfoForServerContext(ctx); ok {
		ci.ResponseHeader().Add("Set-Cookie", auth.SessionCookieHeader("", ra.secure, -1))
	}
	return &v1.Empty{}, nil
}

func (s *Server) Unlock(ctx context.Context, req *v1.UnlockRequest) (*v1.Empty, error) {
	if err := s.ca.Unlock(ctx, req.GetPassphrase()); err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.Empty{}, nil
}

func (s *Server) ListAPITokens(ctx context.Context, _ *v1.Empty) (*v1.ListAPITokensResponse, error) {
	rows, err := s.ca.Queries().ListAPITokens(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.APIToken, 0, len(rows))
	for i := range rows {
		out = append(out, toProtoAPIToken(&rows[i]))
	}
	return &v1.ListAPITokensResponse{Tokens: out}, nil
}

func (s *Server) CreateAPIToken(ctx context.Context, req *v1.CreateAPITokenRequest) (*v1.CreateAPITokenResponse, error) {
	rec, secret, err := s.auth.CreateAPIToken(ctx, uuid.NewV4().String(), req.GetName(), req.GetExpiresInDays())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error())
	}
	_ = s.ca.Queries().InsertAuditLog(ctx, sqlcgen.InsertAuditLogParams{
		Actor:      authFromCtx(ctx).subject,
		Action:     "auth.create_token",
		TargetType: "api_token",
		TargetID:   rec.ID,
		Detail:     rec.Name,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	})
	return &v1.CreateAPITokenResponse{Token: toProtoAPIToken(&rec), Secret: secret}, nil
}

func (s *Server) RevokeAPIToken(ctx context.Context, req *v1.RevokeAPITokenRequest) (*v1.Empty, error) {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	err := s.ca.Queries().RevokeAPIToken(ctx, sqlcgen.RevokeAPITokenParams{
		RevokedAt: sql.NullString{String: nowStr, Valid: true},
		ID:        req.GetId(),
	})
	if err != nil {
		return nil, toConnectErr(err)
	}
	_ = s.ca.Queries().InsertAuditLog(ctx, sqlcgen.InsertAuditLogParams{
		Actor:      authFromCtx(ctx).subject,
		Action:     "auth.revoke_token",
		TargetType: "api_token",
		TargetID:   req.GetId(),
		Detail:     "",
		CreatedAt:  nowStr,
	})
	return &v1.Empty{}, nil
}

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

// ---------------------------------------------------------------------------
// CertificateService & AuditService
// ---------------------------------------------------------------------------

func (s *Server) ListCertificates(ctx context.Context, req *v1.ListCertificatesRequest) (*v1.ListCertificatesResponse, error) {
	var rows []sqlcgen.Certificate
	var err error
	if req.GetCardUuid() != "" {
		rows, err = s.ca.Queries().ListCertificatesByCard(ctx, req.GetCardUuid())
	} else {
		rows, err = s.ca.Queries().ListCertificates(ctx)
	}
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.Certificate, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		if req.GetKind() != "" && r.Kind != req.GetKind() {
			continue
		}
		if !req.GetIncludeRevoked() && r.RevokedAt.Valid {
			continue
		}
		out = append(out, toProtoCert(r))
	}
	return &v1.ListCertificatesResponse{Certificates: out}, nil
}

func (s *Server) GetCertificate(ctx context.Context, req *v1.SerialRequest) (*v1.Certificate, error) {
	r, err := s.ca.Queries().GetCertificate(ctx, strings.ToUpper(strings.TrimSpace(req.GetSerial())))
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoCert(&r), nil
}

func (s *Server) RevokeCertificate(ctx context.Context, req *v1.RevokeCertificateRequest) (*v1.Certificate, error) {
	r, err := s.ca.RevokeCertificate(ctx, req.GetSerial(), req.GetReason(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoCert(&r), nil
}

func (s *Server) IssueCSR(ctx context.Context, req *v1.IssueCSRRequest) (*v1.Certificate, error) {
	r, err := s.ca.IssueCSR(ctx, req.GetCsrPem(), req.GetKind(), req.GetValidityDays(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoCert(&r), nil
}

func (s *Server) ListAuditLogs(ctx context.Context, req *v1.ListAuditLogsRequest) (*v1.ListAuditLogsResponse, error) {
	rows, err := s.ca.ListAuditLogs(ctx, req.GetLimit(), req.GetOffset())
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.AuditLog, 0, len(rows))
	for i := range rows {
		out = append(out, toProtoAudit(&rows[i]))
	}
	return &v1.ListAuditLogsResponse{Logs: out}, nil
}
