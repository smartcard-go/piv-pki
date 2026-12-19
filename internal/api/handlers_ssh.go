package api

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	acmeserver "github.com/misiektoja/go-acme-server"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

// ---------------------------------------------------------------------------
// ACME Visibility RPCs (on PKIService)
// ---------------------------------------------------------------------------

type storedACMEAccount struct {
	Account acmeserver.Account `json:"account"`
}

func (s *Server) ListACMEAccounts(ctx context.Context, _ *v1.Empty) (*v1.ListACMEAccountsResponse, error) {
	rows, err := s.ca.Queries().ListACMEStoreByKind(ctx, "account")
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.ACMEAccountInfo, 0, len(rows))
	for i := range rows {
		var sa storedACMEAccount
		if err := json.Unmarshal(rows[i].Data, &sa); err != nil {
			continue
		}
		a := &sa.Account
		out = append(out, &v1.ACMEAccountInfo{
			Id:                a.ID,
			Status:            string(a.Status),
			KeyThumbprint:     a.KeyThumbprint,
			Contact:           a.Contact,
			ExternalAccountId: a.ExternalAccountID,
			CreatedAt:         a.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	return &v1.ListACMEAccountsResponse{Accounts: out}, nil
}

func (s *Server) ListACMEOrders(ctx context.Context, _ *v1.Empty) (*v1.ListACMEOrdersResponse, error) {
	rows, err := s.ca.Queries().ListACMEStoreByKind(ctx, "order")
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.ACMEOrderInfo, 0, len(rows))
	for i := range rows {
		var o acmeserver.Order
		if err := json.Unmarshal(rows[i].Data, &o); err != nil {
			continue
		}
		ids := make([]string, 0, len(o.Identifiers))
		for _, id := range o.Identifiers {
			ids = append(ids, id.Value)
		}
		out = append(out, &v1.ACMEOrderInfo{
			Id:            o.ID,
			AccountId:     o.AccountID,
			Status:        string(o.Status),
			Identifiers:   ids,
			CertificateId: o.CertificateID,
			ExpiresAt:     o.Expires.UTC().Format(time.RFC3339),
			CreatedAt:     o.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	return &v1.ListACMEOrdersResponse{Orders: out}, nil
}

// ---------------------------------------------------------------------------
// SSHService
// ---------------------------------------------------------------------------

func (s *Server) ListSSHAuthorities(ctx context.Context, _ *v1.Empty) (*v1.ListSSHAuthoritiesResponse, error) {
	rows, err := s.ca.ListSSHAuthorities(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.SSHAuthority, 0, len(rows))
	for i := range rows {
		out = append(out, toProtoSSHAuthority(&rows[i]))
	}
	return &v1.ListSSHAuthoritiesResponse{Authorities: out}, nil
}

func (s *Server) InitSSHCA(ctx context.Context, req *v1.InitSSHCARequest) (*v1.SSHAuthority, error) {
	a, err := s.ca.InitSSHCA(ctx, req.GetRole(), req.GetAlgorithm(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoSSHAuthority(&a), nil
}

func (s *Server) SignSSHKey(ctx context.Context, req *v1.SignSSHKeyRequest) (*v1.SSHCertificate, error) {
	c, err := s.ca.SignSSHKey(ctx, &ca.SSHSignParams{
		CertType:   req.GetCertType(),
		PublicKey:  req.GetPublicKey(),
		KeyID:      req.GetKeyId(),
		Principals: req.GetPrincipals(),
		TTL:        time.Duration(req.GetTtlSeconds()) * time.Second,
		Extensions: req.GetExtensions(),
		Actor:      authFromCtx(ctx).subject,
	})
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoSSHCertificate(&c), nil
}

func (s *Server) ListSSHCertificates(ctx context.Context, req *v1.ListSSHCertificatesRequest) (*v1.ListSSHCertificatesResponse, error) {
	rows, err := s.ca.ListSSHCertificates(ctx, req.GetIncludeRevoked())
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.SSHCertificate, 0, len(rows))
	for i := range rows {
		out = append(out, toProtoSSHCertificate(&rows[i]))
	}
	return &v1.ListSSHCertificatesResponse{Certificates: out}, nil
}

func (s *Server) RevokeSSHCertificate(ctx context.Context, req *v1.RevokeSSHCertificateRequest) (*v1.SSHCertificate, error) {
	c, err := s.ca.RevokeSSHCertificate(ctx, req.GetSerial(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoSSHCertificate(&c), nil
}

func toProtoSSHAuthority(a *sqlcgen.SshAuthority) *v1.SSHAuthority {
	return &v1.SSHAuthority{
		Name:      a.Name,
		Role:      a.Role,
		Algorithm: a.Algorithm,
		PublicKey: a.PublicKey,
		CreatedAt: a.CreatedAt,
	}
}

func toProtoSSHCertificate(c *sqlcgen.SshCertificate) *v1.SSHCertificate {
	var principals []string
	if c.PrincipalsCsv != "" {
		principals = strings.Split(c.PrincipalsCsv, ",")
	}
	return &v1.SSHCertificate{
		Serial:         c.Serial,
		CaName:         c.CaName,
		CertType:       c.CertType,
		KeyId:          c.KeyID,
		Principals:     principals,
		PublicKeyFp:    c.PublicKeyFp,
		ValidAfter:     c.ValidAfter,
		ValidBefore:    c.ValidBefore,
		RevokedAt:      c.RevokedAt.String,
		CertAuthorized: c.CertAuthorized,
		CreatedAt:      c.CreatedAt,
	}
}
