// Package acme embeds github.com/misiektoja/go-acme-server backed by piv-pki's
// CA engine and SQLite database.
package acme

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	acmeserver "github.com/misiektoja/go-acme-server"
	"github.com/misiektoja/go-acme-server/challenge"
	"github.com/misiektoja/go-acme-server/nonce"

	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
	"github.com/smartcard-go/piv-pki/internal/num"
)

// CA is the minimal CA engine boundary consumed by the embedded ACME server.
type CA interface {
	Queries() sqlcgen.Querier
	IssueACMECertDER(ctx context.Context, csrDER []byte, dnsNames []string, ipAddrs []net.IP, notBefore, notAfter time.Time, actor string) ([][]byte, string, error)
	RevokeCertificateByDER(ctx context.Context, certDER []byte, reason int32, actor string) error
}

// defaultHomelabNetworks permits RFC 1918 private LANs and IPv6 ULA in addition
// to public addresses so homelab ACME clients (Caddy, certbot, Traefik) can
// validate http-01 and tls-alpn-01 challenges on internal networks.
var defaultHomelabNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// Options configures the embedded RFC 8555 ACME server.
type Options struct {
	BaseURL              string // e.g. "https://ca.home.arpa:8443/acme"
	AllowInsecureBaseURL bool
	RequireEAB           bool
	AllowedDomains       []string
	AllowedNetworks      []netip.Prefix // nil = public + RFC 1918 + ULA
	ValidityDays         int            // default 90
	Validators           map[acmeserver.ChallengeType]acmeserver.Validator
	Logger               *slog.Logger
}

// New constructs an RFC 8555 *acmeserver.Server backed by engine and sqldb.
// Callers must mount the returned server under the path of opts.BaseURL and
// run srv.Run(ctx) in a goroutine to process challenge validations and issuance.
func New(ctx context.Context, engine CA, sqldb *sql.DB, opts Options) (*acmeserver.Server, error) {
	if opts.ValidityDays <= 0 {
		opts.ValidityDays = 90
	}
	store, err := NewSQLiteStore(ctx, sqldb)
	if err != nil {
		return nil, err
	}
	validators := opts.Validators
	if validators == nil {
		validators, err = defaultValidators(opts.AllowedNetworks)
		if err != nil {
			return nil, err
		}
	}
	return acmeserver.New(acmeserver.Config{
		BaseURL:                   strings.TrimRight(opts.BaseURL, "/"),
		AllowInsecureBaseURL:      opts.AllowInsecureBaseURL,
		Store:                     store,
		Nonces:                    nonce.New(nonce.Options{}),
		Logger:                    opts.Logger,
		Meta:                      acmeserver.DirectoryMeta{ExternalAccountRequired: opts.RequireEAB},
		Issuer:                    &caIssuer{engine: engine, validityDays: opts.ValidityDays, ops: make(map[string]acmeserver.IssueResult)},
		Revoker:                   &caRevoker{engine: engine, ops: make(map[string]bool)},
		Validators:                validators,
		ExternalAccounts:          &eabKeys{q: engine.Queries()},
		SingleUseExternalAccounts: true,
		Policy:                    &hostPolicy{q: engine.Queries(), allowedDomains: opts.AllowedDomains, validityDays: opts.ValidityDays},
		IPIdentifiers:             true,
		RenewalInfo:               acmeserver.LifetimeRenewal{},
	})
}

func defaultValidators(allowed []netip.Prefix) (map[acmeserver.ChallengeType]acmeserver.Validator, error) {
	if allowed == nil {
		allowed = defaultHomelabNetworks
	}
	netOpts := challenge.NetworkOptions{
		Resolver:        systemResolver{},
		AllowedNetworks: allowed,
	}
	httpVal, err := challenge.NewHTTP01(challenge.HTTPOptions{Network: netOpts})
	if err != nil {
		return nil, fmt.Errorf("acme: http-01 validator: %w", err)
	}
	tlsVal, err := challenge.NewTLSALPN01(challenge.TLSALPNOptions{Network: netOpts})
	if err != nil {
		return nil, fmt.Errorf("acme: tls-alpn-01 validator: %w", err)
	}
	dnsVal, err := challenge.NewDNS01(challenge.DNSOptions{Resolver: systemResolver{}})
	if err != nil {
		return nil, fmt.Errorf("acme: dns-01 validator: %w", err)
	}
	return map[acmeserver.ChallengeType]acmeserver.Validator{
		acmeserver.ChallengeHTTP01:    httpVal,
		acmeserver.ChallengeTLSALPN01: tlsVal,
		acmeserver.ChallengeDNS01:     dnsVal,
	}, nil
}

type systemResolver struct{}

func (systemResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

func (systemResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

// ---------------------------------------------------------------------------
// Issuer & Revoker adapters
// ---------------------------------------------------------------------------

type caIssuer struct {
	engine       CA
	validityDays int
	mu           sync.Mutex
	ops          map[string]acmeserver.IssueResult
}

func (i *caIssuer) Issue(ctx context.Context, req acmeserver.IssueRequest) (acmeserver.IssueResult, error) { //nolint:gocritic // acmeserver.Issuer interface takes IssueRequest by value
	i.mu.Lock()
	if prev, ok := i.ops[req.OperationID]; ok {
		i.mu.Unlock()
		return prev, nil
	}
	i.mu.Unlock()

	if req.RecoveryOnly {
		return acmeserver.IssueResult{
			Rejected: acmeserver.NewProblem(acmeserver.ErrorServerInternal, "issuance operation not found for recovery"),
		}, nil
	}
	now := time.Now().UTC()
	if !req.Deadline.IsZero() && now.After(req.Deadline) {
		return acmeserver.IssueResult{
			Rejected: acmeserver.NewProblem(acmeserver.ErrorOrderNotReady, "issuance deadline exceeded"),
		}, nil
	}

	var dnsNames []string
	var ipAddrs []net.IP
	for _, id := range req.Identifiers {
		switch id.Type {
		case acmeserver.IdentifierDNS:
			dnsNames = append(dnsNames, id.Value)
		case acmeserver.IdentifierIP:
			if ip := net.ParseIP(id.Value); ip != nil {
				ipAddrs = append(ipAddrs, ip)
			}
		default:
			// Other identifier types are not enabled in Config.
		}
	}
	notBefore := req.NotBefore
	if notBefore.IsZero() {
		notBefore = now.Add(-5 * time.Minute)
	}
	notAfter := req.NotAfter
	if notAfter.IsZero() {
		notAfter = now.AddDate(0, 0, i.validityDays)
	}

	actor := "acme:" + req.AccountID
	if len(req.AccountID) > 8 {
		actor = "acme:" + req.AccountID[:8]
	}
	chain, serial, err := i.engine.IssueACMECertDER(ctx, req.CSRDER, dnsNames, ipAddrs, notBefore, notAfter, actor)
	if err != nil {
		return acmeserver.IssueResult{
			Rejected: acmeserver.NewProblem(acmeserver.ErrorBadCSR, err.Error()),
		}, nil
	}
	res := acmeserver.IssueResult{Chain: chain, CAReference: serial}
	i.mu.Lock()
	if len(i.ops) >= 2048 {
		clear(i.ops)
	}
	i.ops[req.OperationID] = res
	i.mu.Unlock()
	return res, nil
}

type caRevoker struct {
	engine CA
	mu     sync.Mutex
	ops    map[string]bool
}

func (r *caRevoker) Revoke(ctx context.Context, req acmeserver.RevokeRequest) error {
	r.mu.Lock()
	if r.ops[req.OperationID] {
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()

	actor := "acme:cert-key"
	if req.AccountID != "" {
		actor = "acme:" + req.AccountID
		if len(req.AccountID) > 8 {
			actor = "acme:" + req.AccountID[:8]
		}
	}
	if err := r.engine.RevokeCertificateByDER(ctx, req.DER, num.ClampInt32(req.Reason), actor); err != nil {
		return acmeserver.NewProblem(acmeserver.ErrorAlreadyRevoked, err.Error())
	}
	r.mu.Lock()
	if len(r.ops) >= 2048 {
		clear(r.ops)
	}
	r.ops[req.OperationID] = true
	r.mu.Unlock()
	return nil
}

// ---------------------------------------------------------------------------
// EAB & Policy adapters
// ---------------------------------------------------------------------------

type eabKeys struct {
	q sqlcgen.Querier
}

func (e *eabKeys) MACKey(ctx context.Context, keyID string) ([]byte, error) {
	row, err := e.q.GetACMEEABKey(ctx, keyID)
	if err != nil || row.RevokedAt.Valid || row.UsedAt.Valid {
		return nil, acmeserver.ErrNotFound
	}
	return base64.RawURLEncoding.DecodeString(row.HmacKeyB64)
}

type hostPolicy struct {
	q              sqlcgen.Querier
	allowedDomains []string
	validityDays   int
}

func (p *hostPolicy) NewAccount(ctx context.Context, account *acmeserver.Account) error {
	if account.ExternalAccountID != "" {
		_, _ = p.q.MarkACMEEABKeyUsed(ctx, sqlcgen.MarkACMEEABKeyUsedParams{
			UsedAt: sql.NullString{String: time.Now().UTC().Format(time.RFC3339), Valid: true},
			Kid:    account.ExternalAccountID,
		})
	}
	return nil
}

func (p *hostPolicy) NewOrder(_ context.Context, _ *acmeserver.Account, order *acmeserver.Order) error {
	for _, id := range order.Identifiers {
		if id.Type == acmeserver.IdentifierDNS && !domainAllowed(id.Value, p.allowedDomains) {
			return acmeserver.Problemf(acmeserver.ErrorRejectedIdentifier, "domain %q is not allowed by CA policy", id.Value)
		}
	}
	if order.NotBefore.IsZero() && order.NotAfter.IsZero() {
		now := time.Now().UTC()
		order.NotBefore = now.Add(-5 * time.Minute)
		order.NotAfter = now.AddDate(0, 0, p.validityDays)
	}
	return nil
}

func domainAllowed(domain string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	d := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), "*.")
	for _, a := range allowed {
		suffix := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(a)), ".")
		if suffix == "" {
			continue
		}
		if d == suffix || strings.HasSuffix(d, "."+suffix) {
			return true
		}
	}
	return false
}
