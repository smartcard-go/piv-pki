package api

import (
	"context"
	"database/sql"
	"errors"
	"time"
	"uuid"

	connect "connectrpc.com/connect/v2"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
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
