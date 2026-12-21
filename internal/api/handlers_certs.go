package api

import (
	"context"
	"strings"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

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
	s.notifyEvent(ctx, "warning", "piv-pki: Certificate revoked", "Serial "+r.Serial+" ("+r.Subject+") revoked by "+authFromCtx(ctx).subject)
	return toProtoCert(&r), nil
}

func (s *Server) IssueCSR(ctx context.Context, req *v1.IssueCSRRequest) (*v1.Certificate, error) {
	r, err := s.ca.IssueCSR(ctx, req.GetCsrPem(), req.GetKind(), req.GetValidityDays(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoCert(&r), nil
}

func (s *Server) IssuePKCS12(ctx context.Context, req *v1.IssuePKCS12Request) (*v1.IssuePKCS12Response, error) {
	rec, p12DER, filename, err := s.ca.IssuePKCS12(ctx, &ca.PKCS12Params{
		CommonName:   req.GetCommonName(),
		Email:        req.GetEmail(),
		DNSNames:     req.GetDnsNames(),
		Kind:         req.GetKind(),
		ValidityDays: req.GetValidityDays(),
		Passphrase:   req.GetPassphrase(),
		Actor:        authFromCtx(ctx).subject,
	})
	if err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.IssuePKCS12Response{
		Certificate: toProtoCert(&rec),
		P12Der:      p12DER,
		Filename:    filename,
	}, nil
}

func (s *Server) LintCertificate(ctx context.Context, req *v1.SerialRequest) (*v1.LintCertificateResponse, error) {
	rep, err := s.ca.LintCertificate(ctx, req.GetSerial())
	if err != nil {
		return nil, toConnectErr(err)
	}
	findings := make([]*v1.LintFinding, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		findings = append(findings, &v1.LintFinding{
			Name:   f.Name,
			Status: f.Status,
			Detail: f.Detail,
		})
	}
	return &v1.LintCertificateResponse{
		Serial:     rep.Serial,
		ErrorCount: rep.ErrorCount,
		WarnCount:  rep.WarnCount,
		Findings:   findings,
	}, nil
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

func (s *Server) VerifyAuditChain(ctx context.Context, _ *v1.Empty) (*v1.VerifyAuditChainResponse, error) {
	rep, err := s.ca.VerifyAuditChain(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.VerifyAuditChainResponse{
		Valid:           rep.Valid,
		TotalEntries:    rep.TotalEntries,
		VerifiedEntries: rep.VerifiedEntries,
		LegacyEntries:   rep.LegacyEntries,
		BrokenAtId:      rep.BrokenAtID,
		Message:         rep.Message,
	}, nil
}
