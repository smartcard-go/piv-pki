package api_test

import (
	"strings"
	"testing"

	connect "connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectinprocess"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/gen/go/pivpki/v1/pivpkiv1connect"
	"github.com/smartcard-go/piv-pki/internal/api"
	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
)

func TestSecurityAuthBoundariesAndNoKeyLeakage(t *testing.T) {
	orig := pkcs8.Iterations
	pkcs8.Iterations = 1000
	t.Cleanup(func() { pkcs8.Iterations = orig })

	ctx := t.Context()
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

	authMgr := auth.New(eng.Queries(), auth.Options{})
	if err := authMgr.SetPassword(ctx, "super-secret-admin-pw"); err != nil {
		t.Fatal(err)
	}

	srv := api.New(eng, authMgr)
	cc := connect.NewClient(connectinprocess.New(srv.ConnectServer()))

	pkiCli := pivpkiv1connect.NewPKIServiceClient(cc)
	sshCli := pivpkiv1connect.NewSSHServiceClient(cc)

	// 1. Unauthenticated calls to admin RPCs must fail with CodeUnauthenticated.
	assertUnauth := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected unauthenticated error, got nil", name)
		}
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("%s: expected CodeUnauthenticated, got %v (%v)", name, connect.CodeOf(err), err)
		}
	}
	_, err = pkiCli.ListAuthorities(ctx, &v1.Empty{})
	assertUnauth("ListAuthorities", err)
	_, err = pkiCli.CreateACMEEABKey(ctx, &v1.CreateACMEEABKeyRequest{Name: "unauth"})
	assertUnauth("CreateACMEEABKey", err)
	_, err = pkiCli.ListACMEAccounts(ctx, &v1.Empty{})
	assertUnauth("ListACMEAccounts", err)
	_, err = pkiCli.ListACMEOrders(ctx, &v1.Empty{})
	assertUnauth("ListACMEOrders", err)
	_, err = sshCli.ListSSHAuthorities(ctx, &v1.Empty{})
	assertUnauth("ListSSHAuthorities", err)
	_, err = sshCli.InitSSHCA(ctx, &v1.InitSSHCARequest{Role: "user"})
	assertUnauth("InitSSHCA", err)

	// 2. Authenticated responses must NEVER leak private key material.
	authCtx := api.WithAuthForTest(ctx, "admin")
	if _, err := pkiCli.InitPKI(authCtx, &v1.InitPKIRequest{
		Profile:      "piv-i",
		Organization: "Security Audit Lab",
		Country:      "SE",
		Passphrase:   "audit-passphrase-1234",
	}); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if _, err := sshCli.InitSSHCA(authCtx, &v1.InitSSHCARequest{Role: "user", Algorithm: "ed25519"}); err != nil {
		t.Fatalf("InitSSHCA: %v", err)
	}

	auths, err := pkiCli.ListAuthorities(authCtx, &v1.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range auths.GetAuthorities() {
		if strings.Contains(a.GetCertPem(), "PRIVATE KEY") {
			t.Fatalf("authority %s leaked private key in CertPem", a.GetName())
		}
	}
	sshAuths, err := sshCli.ListSSHAuthorities(authCtx, &v1.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range sshAuths.GetAuthorities() {
		if strings.Contains(a.GetPublicKey(), "PRIVATE KEY") {
			t.Fatalf("SSH authority %s leaked private key in PublicKey", a.GetName())
		}
	}
}
