package acme_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	acmeserver "github.com/misiektoja/go-acme-server"
	"github.com/misiektoja/go-acme-server/challenge"
	"github.com/misiektoja/go-acme-server/storetest"
	xacme "golang.org/x/crypto/acme"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/acme"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
)

func TestSQLiteStoreContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) acmeserver.Store {
		t.Helper()
		ctx := t.Context()
		sqldb, err := db.Open(ctx, ":memory:")
		if err != nil {
			t.Fatalf("open db: %v", err)
		}
		t.Cleanup(func() { _ = sqldb.Close() })
		st, err := acme.NewSQLiteStore(ctx, sqldb)
		if err != nil {
			t.Fatalf("new sqlite store: %v", err)
		}
		return st
	})
}

type loopbackResolver struct{}

func (loopbackResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func setupACMETestCA(t *testing.T) (*ca.Engine, *sql.DB, *x509.CertPool) {
	t.Helper()
	orig := pkcs8.Iterations
	pkcs8.Iterations = 1000
	t.Cleanup(func() { pkcs8.Iterations = orig })

	ctx := t.Context()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	eng, err := ca.New(ctx, sqldb)
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	t.Cleanup(eng.Close)

	_, auths, _, err := eng.InitPKI(ctx, &ca.InitParams{
		Profile:      "piv-i",
		Organization: "ACME Test Homelab",
		Country:      "SE",
		BaseURL:      "http://pki.home.arpa",
		Passphrase:   "test-passphrase-1234",
		Actor:        "test",
	})
	if err != nil {
		t.Fatalf("init pki: %v", err)
	}
	roots := x509.NewCertPool()
	for i := range auths {
		if auths[i].Role == "root" {
			roots.AppendCertsFromPEM([]byte(auths[i].CertPem))
		}
	}
	return eng, sqldb, roots
}

func TestACMEEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	eng, sqldb, roots := setupACMETestCA(t)

	// Start a loopback HTTP-01 responder.
	var mu sync.RWMutex
	tokens := make(map[string]string)
	challSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
		mu.RLock()
		val, ok := tokens[tok]
		mu.RUnlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(val))
	}))
	defer challSrv.Close()
	_, portStr, err := net.SplitHostPort(challSrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split challenge addr: %v", err)
	}
	var challPort int
	for _, ch := range portStr {
		challPort = challPort*10 + int(ch-'0')
	}

	httpVal, err := challenge.NewHTTP01(challenge.HTTPOptions{
		Network: challenge.NetworkOptions{
			Resolver:        loopbackResolver{},
			AllowedNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		},
		TestPort: challPort,
	})
	if err != nil {
		t.Fatalf("new http-01 validator: %v", err)
	}

	var handler http.Handler
	acmeTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	defer acmeTLS.Close()

	srv, err := acme.New(ctx, eng, sqldb, acme.Options{
		BaseURL:        acmeTLS.URL + "/acme",
		RequireEAB:     true,
		AllowedDomains: []string{"home.arpa"},
		ValidityDays:   30,
		Validators: map[acmeserver.ChallengeType]acmeserver.Validator{
			acmeserver.ChallengeHTTP01: httpVal,
		},
	})
	if err != nil {
		t.Fatalf("acme.New: %v", err)
	}
	handler = srv
	go func() { _ = srv.Run(ctx) }()

	acctKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("gen account key: %v", err)
	}
	client := &xacme.Client{
		Key:          acctKey,
		DirectoryURL: acmeTLS.URL + "/acme/directory",
		HTTPClient:   acmeTLS.Client(),
	}

	// 1. Registration without EAB must fail.
	if _, err := client.Register(ctx, &xacme.Account{Contact: []string{"mailto:ops@home.arpa"}}, xacme.AcceptTOS); err == nil {
		t.Fatal("expected registration without EAB to fail")
	}

	// 2. Create EAB credential and register.
	eabRec, hmacB64, err := eng.CreateACMEEABKey(ctx, "test-client", "admin")
	if err != nil {
		t.Fatalf("create EAB: %v", err)
	}
	hmacRaw, err := base64.RawURLEncoding.DecodeString(hmacB64)
	if err != nil {
		t.Fatalf("decode hmac: %v", err)
	}
	acct, err := client.Register(ctx, &xacme.Account{
		Contact: []string{"mailto:ops@home.arpa"},
		ExternalAccountBinding: &xacme.ExternalAccountBinding{
			KID: eabRec.Kid,
			Key: hmacRaw,
		},
	}, xacme.AcceptTOS)
	if err != nil {
		t.Fatalf("register with EAB: %v", err)
	}
	if acct.URI == "" {
		t.Fatal("expected non-empty account URI")
	}

	// 3. Reusing the same EAB key with a second account key must fail.
	otherKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	otherClient := &xacme.Client{
		Key:          otherKey,
		DirectoryURL: acmeTLS.URL + "/acme/directory",
		HTTPClient:   acmeTLS.Client(),
	}
	if _, err := otherClient.Register(ctx, &xacme.Account{
		ExternalAccountBinding: &xacme.ExternalAccountBinding{
			KID: eabRec.Kid,
			Key: hmacRaw,
		},
	}, xacme.AcceptTOS); err == nil {
		t.Fatal("expected EAB reuse to be rejected")
	}

	// 4. Disallowed domain must be rejected.
	if _, err := client.AuthorizeOrder(ctx, xacme.DomainIDs("evil.example")); err == nil {
		t.Fatal("expected disallowed domain to be rejected")
	}

	// Helper to run an order + http-01 challenge + finalize and verify chain.
	issueAndVerify := func(t *testing.T, domain string, csrDER []byte) []*x509.Certificate {
		t.Helper()
		order, err := client.AuthorizeOrder(ctx, xacme.DomainIDs(domain))
		if err != nil {
			t.Fatalf("authorize order %s: %v", domain, err)
		}
		for _, authzURL := range order.AuthzURLs {
			az, err := client.GetAuthorization(ctx, authzURL)
			if err != nil {
				t.Fatalf("get authz: %v", err)
			}
			var httpChall *xacme.Challenge
			for _, c := range az.Challenges {
				if c.Type == "http-01" {
					httpChall = c
					break
				}
			}
			if httpChall == nil {
				t.Fatal("missing http-01 challenge")
			}
			keyAuth, err := client.HTTP01ChallengeResponse(httpChall.Token)
			if err != nil {
				t.Fatalf("http-01 keyAuth: %v", err)
			}
			mu.Lock()
			tokens[httpChall.Token] = keyAuth
			mu.Unlock()
			if _, err := client.Accept(ctx, httpChall); err != nil {
				t.Fatalf("accept challenge: %v", err)
			}
			if _, err := client.WaitAuthorization(ctx, authzURL); err != nil {
				t.Fatalf("wait authz: %v", err)
			}
		}
		if _, err := client.WaitOrder(ctx, order.URI); err != nil {
			t.Fatalf("wait order: %v", err)
		}
		ders, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
		if err != nil {
			t.Fatalf("finalize order: %v", err)
		}
		if len(ders) < 2 {
			t.Fatalf("expected leaf + issuing chain, got %d certs", len(ders))
		}
		certs := make([]*x509.Certificate, 0, len(ders))
		inters := x509.NewCertPool()
		for i, der := range ders {
			c, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatalf("parse cert[%d]: %v", i, err)
			}
			certs = append(certs, c)
			if i > 0 {
				inters.AddCert(c)
			}
		}
		if _, err := certs[0].Verify(x509.VerifyOptions{
			DNSName:       domain,
			Roots:         roots,
			Intermediates: inters,
		}); err != nil {
			t.Fatalf("verify chain for %s: %v", domain, err)
		}
		return certs
	}

	// 5. Issue classical ECDSA P-384 TLS certificate and revoke it.
	leafKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ecCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "app.home.arpa"},
		DNSNames: []string{"app.home.arpa"},
	}, leafKey)
	if err != nil {
		t.Fatalf("create ECDSA CSR: %v", err)
	}
	ecChain := issueAndVerify(t, "app.home.arpa", ecCSR)

	if err := client.RevokeCert(ctx, nil, ecChain[0].Raw, xacme.CRLReasonSuperseded); err != nil {
		t.Fatalf("revoke cert: %v", err)
	}
	rec, err := eng.Queries().GetCertificate(ctx, pki.SerialHex(ecChain[0].SerialNumber))
	if err != nil {
		t.Fatalf("get revoked cert: %v", err)
	}
	if !rec.RevokedAt.Valid {
		t.Fatal("expected certificate to be marked revoked in DB")
	}

	// 6. Switch default Issuing CA to post-quantum ML-DSA-65 and issue an ML-DSA-65 TLS cert via ACME!
	if _, err := eng.CreateIssuingCA(ctx, "issuing-pqc", "root", "mldsa65", true, "admin"); err != nil {
		t.Fatalf("create ML-DSA-65 issuing CA: %v", err)
	}
	pqcKey, err := pki.MLDSA65.Generate()
	if err != nil {
		t.Fatalf("gen ML-DSA-65 key: %v", err)
	}
	pqcCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "pqc.home.arpa"},
		DNSNames: []string{"pqc.home.arpa"},
	}, pqcKey)
	if err != nil {
		t.Fatalf("create ML-DSA-65 CSR: %v", err)
	}
	pqcChain := issueAndVerify(t, "pqc.home.arpa", pqcCSR)
	if pqcChain[0].SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("expected ML-DSA-65 signature algorithm, got %v", pqcChain[0].SignatureAlgorithm)
	}
}
