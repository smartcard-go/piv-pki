package api_test

import (
	"context"
	"testing"

	connect "connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectinprocess"
	"connectrpc.com/grpchealth/v2"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/gen/go/pivpki/v1/pivpkiv1connect"
	"github.com/smartcard-go/piv-pki/internal/api"
	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
)

func TestAPIInProcess(t *testing.T) {
	orig := pkcs8.Iterations
	pkcs8.Iterations = 1000
	t.Cleanup(func() { pkcs8.Iterations = orig })

	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	eng, err := ca.New(ctx, sqldb)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)

	srv := api.New(eng, auth.New(eng.Queries(), auth.Options{}), api.Options{
		Reflect:   true,
		RateLimit: false,
	})
	cc := connect.NewClient(connectinprocess.New(srv.ConnectServer()))

	// 1. Health check works unauthenticated.
	hc := grpchealth.NewClient(cc)
	hresp, err := hc.Check(ctx, &grpchealth.CheckRequest{Service: pivpkiv1connect.PKIServiceName})
	if err != nil || hresp.Status != grpchealth.StatusServing {
		t.Fatalf("health check failed: resp=%v err=%v", hresp, err)
	}

	// 2. Unauthenticated call to protected RPC is rejected.
	pc := pivpkiv1connect.NewPKIServiceClient(cc)
	if _, err := pc.GetDashboard(ctx, &v1.Empty{}); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated, got %v", err)
	}

	// 3. Protovalidate rejects short password on Setup.
	ac := pivpkiv1connect.NewAuthServiceClient(cc)
	if _, err := ac.Setup(ctx, &v1.SetupRequest{Password: "short"}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument from protovalidate, got %v", err)
	}

	// 4. Setup + Login with Argon2id (atomic setup, no raw token in body).
	if _, err := ac.Setup(ctx, &v1.SetupRequest{Password: "very-strong-password"}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if _, err := ac.Setup(ctx, &v1.SetupRequest{Password: "another-strong-password"}); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("expected AlreadyExists on second Setup, got %v", err)
	}
	if _, err := ac.Login(ctx, &v1.LoginRequest{Password: "wrong"}); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated on bad password, got %v", err)
	}
	loginResp, err := ac.Login(ctx, &v1.LoginRequest{Password: "very-strong-password"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if loginResp.GetToken() != "" {
		t.Fatal("expected empty token in LoginResponse body (HttpOnly cookie only)")
	}

	// 5. Authenticated context passes and protovalidate rejects invalid CSR kind.
	authCtx := api.WithAuthForTest(ctx, "admin")
	if _, err := pc.InitPKI(authCtx, &v1.InitPKIRequest{
		Profile:      "piv-i",
		Organization: "InProcess Lab",
		Passphrase:   "ca-passphrase-123",
	}); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	certc := pivpkiv1connect.NewCertificateServiceClient(cc)
	if _, err := certc.IssueCSR(authCtx, &v1.IssueCSRRequest{CsrPem: "x", Kind: "invalid"}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for bad CSR kind, got %v", err)
	}
}
