package api_test

import (
	"testing"

	connect "connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectinprocess"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/gen/go/pivpki/v1/pivpkiv1connect"
	"github.com/smartcard-go/piv-pki/internal/api"
	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
)

func TestCardholderSelfServiceAndRBAC(t *testing.T) {
	sqldb, err := db.Open(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	engine, err := ca.New(t.Context(), sqldb)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)

	authMgr := auth.New(engine.Queries(), auth.Options{})
	srv := api.New(engine, authMgr)
	cc := connect.NewClient(connectinprocess.New(srv.ConnectServer()))

	adminCtx := api.WithAuthForTest(t.Context(), "admin")
	pkiClient := pivpkiv1connect.NewPKIServiceClient(cc)
	if _, err := pkiClient.InitPKI(adminCtx, &v1.InitPKIRequest{
		Profile:      "piv",
		Organization: "SelfService Test Org",
		Country:      "SE",
		BaseUrl:      "http://pki.local:8080",
		Passphrase:   "test-passphrase-123",
	}); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}

	chClient := pivpkiv1connect.NewCardholderServiceClient(cc)
	holder, err := chClient.CreateCardholder(adminCtx, &v1.CreateCardholderRequest{
		Name:  "Alice Example",
		Email: "alice@example.com",
	})
	if err != nil {
		t.Fatalf("CreateCardholder: %v", err)
	}
	cardClient := pivpkiv1connect.NewCardServiceClient(cc)
	card, err := cardClient.CreateCard(adminCtx, &v1.CreateCardRequest{
		CardholderId: holder.GetId(),
		Label:        "Alice Primary PIV",
	})
	if err != nil {
		t.Fatalf("CreateCard: %v", err)
	}

	// Cardholder session can call SelfService, but is denied admin RPCs.
	holderCtx := api.WithCardholderAuthForTest(t.Context(), "oidc:alice@example.com")
	if _, err := chClient.ListCardholders(holderCtx, &v1.Empty{}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("cardholder ListCardholders code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	selfClient := pivpkiv1connect.NewSelfServiceClient(cc)
	prof, err := selfClient.GetMyProfile(holderCtx, &v1.Empty{})
	if err != nil {
		t.Fatalf("GetMyProfile: %v", err)
	}
	if prof.GetCardholder().GetEmail() != "alice@example.com" || len(prof.GetCards()) != 1 {
		t.Fatalf("unexpected self profile: email=%q cards=%d", prof.GetCardholder().GetEmail(), len(prof.GetCards()))
	}

	renew, err := selfClient.RequestMyRenewal(holderCtx, &v1.RequestMyRenewalRequest{
		CardUuid: card.GetCardUuid(),
	})
	if err != nil {
		t.Fatalf("RequestMyRenewal: %v", err)
	}
	if renew.GetSecret() == "" {
		t.Fatal("expected non-empty renewal enrollment secret")
	}
}
