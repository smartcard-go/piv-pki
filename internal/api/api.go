// Package api implements the ConnectRPC v2 service handlers and auth middleware
// for piv-pki-server.
package api

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	connect "connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	connectcors "connectrpc.com/cors"
	"connectrpc.com/grpchealth/v2"
	"connectrpc.com/grpcreflect/v2"
	"connectrpc.com/otelconnect"
	"connectrpc.com/validate"
	"github.com/rs/cors"
	"golang.org/x/time/rate"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/gen/go/pivpki/v1/pivpkiv1connect"
	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

type ctxKey struct{}

type reqAuth struct {
	subject       string
	authenticated bool
	sessionCookie string
	secure        bool
	clientIP      string
}

// WithAuthForTest attaches an authenticated subject to ctx for in-process testing.
func WithAuthForTest(ctx context.Context, subject string) context.Context {
	return context.WithValue(ctx, ctxKey{}, reqAuth{
		subject:       subject,
		authenticated: subject != "",
	})
}

func authFromCtx(ctx context.Context) reqAuth {
	if v, ok := ctx.Value(ctxKey{}).(reqAuth); ok {
		return v
	}
	return reqAuth{}
}

// Public procedures that do not require an admin session or API token.
var unauthenticatedProcedures = map[string]bool{
	pivpkiv1connect.AuthServiceStatusProcedure:                   true,
	pivpkiv1connect.AuthServiceSetupProcedure:                    true,
	pivpkiv1connect.AuthServiceLoginProcedure:                    true,
	pivpkiv1connect.AuthServiceLogoutProcedure:                   true,
	pivpkiv1connect.EnrollmentServiceGetEnrollmentProcedure:      true,
	pivpkiv1connect.EnrollmentServiceSubmitPublicKeysProcedure:   true,
	pivpkiv1connect.EnrollmentServiceCompleteEnrollmentProcedure: true,
}

var rateLimitedProcedures = map[string]bool{
	pivpkiv1connect.AuthServiceSetupProcedure:                    true,
	pivpkiv1connect.AuthServiceLoginProcedure:                    true,
	pivpkiv1connect.AuthServiceUnlockProcedure:                   true,
	pivpkiv1connect.EnrollmentServiceGetEnrollmentProcedure:      true,
	pivpkiv1connect.EnrollmentServiceSubmitPublicKeysProcedure:   true,
	pivpkiv1connect.EnrollmentServiceCompleteEnrollmentProcedure: true,
}

var allServices = []string{
	pivpkiv1connect.AuthServiceName,
	pivpkiv1connect.PKIServiceName,
	pivpkiv1connect.CardholderServiceName,
	pivpkiv1connect.CardServiceName,
	pivpkiv1connect.EnrollmentServiceName,
	pivpkiv1connect.CertificateServiceName,
	pivpkiv1connect.AuditServiceName,
}

// Options configures optional ConnectRPC server features.
type Options struct {
	Reflect     bool     // enable gRPC server reflection (v1 + v1alpha)
	CORSOrigins []string // allowed cross-origin browser origins; empty = same-origin only
	RateLimit   bool     // enable per-IP rate limiting on auth and enrollment RPCs
}

type ipLimiter struct {
	mu       sync.Mutex
	limiters map[string]*limiterEntry
}

type limiterEntry struct {
	lim      *rate.Limiter
	lastSeen time.Time
}

func (l *ipLimiter) allow(ip string) bool {
	if ip == "" {
		ip = "local"
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.limiters == nil {
		l.limiters = make(map[string]*limiterEntry)
	}
	if len(l.limiters) > 4096 {
		for k, v := range l.limiters {
			if now.Sub(v.lastSeen) > 10*time.Minute {
				delete(l.limiters, k)
			}
		}
	}
	e, ok := l.limiters[ip]
	if !ok {
		// 10 requests/minute sustained with a burst of 15.
		e = &limiterEntry{lim: rate.NewLimiter(rate.Every(6*time.Second), 15)}
		l.limiters[ip] = e
	}
	e.lastSeen = now
	return e.lim.Allow()
}

// Server wraps the CA engine and authenticator and implements all ConnectRPC v2 services.
type Server struct {
	ca      *ca.Engine
	auth    auth.Authenticator
	opts    Options
	limiter ipLimiter
}

// New constructs a Server with optional ConnectRPC server configuration.
func New(engine *ca.Engine, authMgr auth.Authenticator, opts ...Options) *Server {
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	return &Server{ca: engine, auth: authMgr, opts: o}
}

// ConnectServer constructs the configured *connect.Server with all services,
// grpchealth/v2, optional grpcreflect/v2, and interceptors (otelconnect,
// rate limiting, auth, and protovalidate). Useful with connectinprocess for tests.
func (s *Server) ConnectServer() *connect.Server {
	var interceptors []connect.ServerInterceptor
	if otelInt, err := otelconnect.NewServerInterceptor(); err == nil {
		interceptors = append(interceptors, otelInt)
	}
	if s.opts.RateLimit {
		interceptors = append(interceptors, s.rateLimitInterceptor)
	}
	interceptors = append(interceptors, s.authInterceptor, validate.NewServerInterceptor())

	cs := connect.NewServer(interceptors...)
	pivpkiv1connect.RegisterAuthServiceHandler(cs, s)
	pivpkiv1connect.RegisterPKIServiceHandler(cs, s)
	pivpkiv1connect.RegisterCardholderServiceHandler(cs, s)
	pivpkiv1connect.RegisterCardServiceHandler(cs, s)
	pivpkiv1connect.RegisterEnrollmentServiceHandler(cs, s)
	pivpkiv1connect.RegisterCertificateServiceHandler(cs, s)
	pivpkiv1connect.RegisterAuditServiceHandler(cs, s)

	grpchealth.Register(cs, grpchealth.NewStaticChecker(allServices...))
	if s.opts.Reflect {
		grpcreflect.Register(cs, grpcreflect.WithNamer(grpcreflect.NamerFunc(func() []string {
			return allServices
		})))
	}
	return cs
}

// Mount registers all ConnectRPC v2 services on mux and wraps it with security
// headers, auth context extraction, Go stdlib CSRF protection
// (http.CrossOriginProtection), and optional CORS (connectrpc.com/cors + rs/cors).
func (s *Server) Mount(mux *http.ServeMux) http.Handler {
	connecthttp.Mount(mux, s.ConnectServer(), connecthttp.WithReadMaxBytes(12<<20))

	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := w.Header()
		hdr.Set("X-Content-Type-Options", "nosniff")
		hdr.Set("X-Frame-Options", "DENY")
		hdr.Set("Referrer-Policy", "no-referrer")
		hdr.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-ancestors 'none'")

		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		ra := reqAuth{
			secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
			clientIP: host,
		}
		if c, err := r.Cookie(auth.SessionCookieName); err == nil {
			ra.sessionCookie = c.Value
		}
		if subj, ok := s.auth.Authenticate(r.Context(), r); ok {
			ra.subject = subj
			ra.authenticated = true
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, ra)))
	})

	// CSRF protection for browser requests carrying session cookies.
	csrf := http.NewCrossOriginProtection()
	var origins []string
	for _, o := range s.opts.CORSOrigins {
		o = strings.TrimSpace(o)
		if o != "" && o != "*" {
			origins = append(origins, o)
			_ = csrf.AddTrustedOrigin(o)
		}
	}
	h = csrf.Handler(h)

	if len(origins) > 0 {
		c := cors.New(cors.Options{
			AllowedOrigins:   origins,
			AllowedMethods:   connectcors.AllowedMethods(),
			AllowedHeaders:   slices.Concat(connectcors.AllowedHeaders(), []string{"Authorization"}),
			ExposedHeaders:   connectcors.ExposedHeaders(),
			AllowCredentials: true,
			MaxAge:           7200,
		})
		h = c.Handler(h)
	}
	return h
}

func (s *Server) rateLimitInterceptor(next connect.ServerFunc) connect.ServerFunc {
	return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
		if rateLimitedProcedures[spec.Procedure] {
			ip := authFromCtx(ctx).clientIP
			if !s.limiter.allow(ip) {
				return connect.NewError(connect.CodeResourceExhausted, "too many requests; try again shortly")
			}
		}
		return next(ctx, spec, stream)
	}
}

func (*Server) authInterceptor(next connect.ServerFunc) connect.ServerFunc {
	return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
		if isPublicProcedure(spec.Procedure) {
			return next(ctx, spec, stream)
		}
		if !authFromCtx(ctx).authenticated {
			return connect.NewError(connect.CodeUnauthenticated, "authentication required")
		}
		return next(ctx, spec, stream)
	}
}

func isPublicProcedure(proc string) bool {
	if unauthenticatedProcedures[proc] {
		return true
	}
	return strings.HasPrefix(proc, "/grpc.health.v1.") ||
		strings.HasPrefix(proc, "/grpc.reflection.v1.") ||
		strings.HasPrefix(proc, "/grpc.reflection.v1alpha.")
}

// ---------------------------------------------------------------------------
// AuthService
// ---------------------------------------------------------------------------

func (s *Server) Status(ctx context.Context, _ *v1.Empty) (*v1.AuthStatusResponse, error) {
	configured, err := s.auth.IsConfigured(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	ra := authFromCtx(ctx)
	return &v1.AuthStatusResponse{
		AdminConfigured: configured,
		Authenticated:   ra.authenticated,
		Subject:         ra.subject,
		PkiInitialized:  s.ca.IsInitialized(),
		PkiUnlocked:     s.ca.IsUnlocked(),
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
		return nil, connect.NewError(connect.CodeUnauthenticated, "invalid password")
	}
	tok, err := s.auth.CreateSession(ctx, "admin")
	if err != nil {
		return nil, toConnectErr(err)
	}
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
	return &v1.CreateAPITokenResponse{Token: toProtoAPIToken(&rec), Secret: secret}, nil
}

func (s *Server) RevokeAPIToken(ctx context.Context, req *v1.RevokeAPITokenRequest) (*v1.Empty, error) {
	err := s.ca.Queries().RevokeAPIToken(ctx, sqlcgen.RevokeAPITokenParams{
		RevokedAt: sql.NullString{String: time.Now().UTC().Format(time.RFC3339), Valid: true},
		ID:        req.GetId(),
	})
	if err != nil {
		return nil, toConnectErr(err)
	}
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
			SizeBytes:  clampInt32(int64(len(c.Der))),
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

// ---------------------------------------------------------------------------
// CardholderService
// ---------------------------------------------------------------------------

func (s *Server) ListCardholders(ctx context.Context, _ *v1.Empty) (*v1.ListCardholdersResponse, error) {
	rows, err := s.ca.Queries().ListCardholders(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.Cardholder, 0, len(rows))
	for i := range rows {
		out = append(out, toProtoCardholder(&rows[i], false))
	}
	return &v1.ListCardholdersResponse{Cardholders: out}, nil
}

func (s *Server) GetCardholder(ctx context.Context, req *v1.IDRequest) (*v1.Cardholder, error) {
	r, err := s.ca.Queries().GetCardholder(ctx, req.GetId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoCardholder(&r, true), nil
}

func (s *Server) CreateCardholder(ctx context.Context, req *v1.CreateCardholderRequest) (*v1.Cardholder, error) {
	r, err := s.ca.CreateCardholder(ctx, &sqlcgen.InsertCardholderParams{
		Name:                req.GetName(),
		Email:               req.GetEmail(),
		Upn:                 req.GetUpn(),
		EmployeeAffiliation: req.GetEmployeeAffiliation(),
		OrgAffiliation1:     req.GetOrgAffiliation_1(),
		OrgAffiliation2:     req.GetOrgAffiliation_2(),
		AgencySerial:        req.GetAgencySerial(),
	}, authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoCardholder(&r, false), nil
}

func (s *Server) UpdateCardholder(ctx context.Context, req *v1.UpdateCardholderRequest) (*v1.Cardholder, error) {
	r, err := s.ca.UpdateCardholder(ctx, &sqlcgen.UpdateCardholderParams{
		ID:                  req.GetId(),
		Name:                req.GetName(),
		Email:               req.GetEmail(),
		Upn:                 req.GetUpn(),
		EmployeeAffiliation: req.GetEmployeeAffiliation(),
		OrgAffiliation1:     req.GetOrgAffiliation_1(),
		OrgAffiliation2:     req.GetOrgAffiliation_2(),
		AgencySerial:        req.GetAgencySerial(),
	}, authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return toProtoCardholder(&r, false), nil
}

func (s *Server) DeleteCardholder(ctx context.Context, req *v1.IDRequest) (*v1.Empty, error) {
	if err := s.ca.DeleteCardholder(ctx, req.GetId(), authFromCtx(ctx).subject); err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.Empty{}, nil
}

func (s *Server) SetFacialImage(ctx context.Context, req *v1.SetFacialImageRequest) (*v1.Empty, error) {
	if err := s.ca.SetFacialImage(ctx, req.GetCardholderId(), req.GetData(), req.GetMime(), authFromCtx(ctx).subject); err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.Empty{}, nil
}

// ---------------------------------------------------------------------------
// CardService
// ---------------------------------------------------------------------------

func (s *Server) ListCards(ctx context.Context, req *v1.ListCardsRequest) (*v1.ListCardsResponse, error) {
	var rows []sqlcgen.Card
	var err error
	if req.GetCardholderId() != "" {
		rows, err = s.ca.Queries().ListCardsByCardholder(ctx, req.GetCardholderId())
	} else {
		rows, err = s.ca.Queries().ListCards(ctx)
	}
	if err != nil {
		return nil, toConnectErr(err)
	}
	names := map[string]string{}
	if holders, err := s.ca.Queries().ListCardholders(ctx); err == nil {
		for i := range holders {
			names[holders[i].ID] = holders[i].Name
		}
	}
	out := make([]*v1.Card, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		out = append(out, toProtoCard(r, names[r.CardholderID]))
	}
	return &v1.ListCardsResponse{Cards: out}, nil
}

func (s *Server) GetCard(ctx context.Context, req *v1.CardUUIDRequest) (*v1.CardDetail, error) {
	c, err := s.ca.Queries().GetCard(ctx, req.GetCardUuid())
	if err != nil {
		return nil, toConnectErr(err)
	}
	h, err := s.ca.Queries().GetCardholder(ctx, c.CardholderID)
	if err != nil {
		return nil, toConnectErr(err)
	}
	certs, err := s.ca.Queries().ListCertificatesByCard(ctx, c.CardUuid)
	if err != nil {
		return nil, toConnectErr(err)
	}
	keys, err := s.ca.Queries().ListEscrowedKeysByCardholder(ctx, h.ID)
	if err != nil {
		return nil, toConnectErr(err)
	}
	pCerts := make([]*v1.Certificate, 0, len(certs))
	for i := range certs {
		pCerts = append(pCerts, toProtoCert(&certs[i]))
	}
	pKeys := make([]*v1.EscrowedKey, 0)
	for i := range keys {
		if keys[i].CardUuid == c.CardUuid {
			pKeys = append(pKeys, toProtoEscrowedKey(&keys[i]))
		}
	}
	return &v1.CardDetail{
		Card:         toProtoCard(&c, h.Name),
		Cardholder:   toProtoCardholder(&h, true),
		Certificates: pCerts,
		EscrowedKeys: pKeys,
	}, nil
}

func (s *Server) CreateCard(ctx context.Context, req *v1.CreateCardRequest) (*v1.Card, error) {
	c, err := s.ca.CreateCard(ctx, req.GetCardholderId(), req.GetLabel(), req.GetValidityDays(), req.GetMaxObjectSize(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	h, _ := s.ca.Queries().GetCardholder(ctx, c.CardholderID)
	return toProtoCard(&c, h.Name), nil
}

func (s *Server) RevokeCard(ctx context.Context, req *v1.RevokeCardRequest) (*v1.Empty, error) {
	if err := s.ca.RevokeCard(ctx, req.GetCardUuid(), req.GetReason(), authFromCtx(ctx).subject); err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.Empty{}, nil
}

func (s *Server) DeleteCard(ctx context.Context, req *v1.CardUUIDRequest) (*v1.Empty, error) {
	if err := s.ca.DeleteCard(ctx, req.GetCardUuid(), authFromCtx(ctx).subject); err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.Empty{}, nil
}

func (s *Server) CreateEnrollmentToken(ctx context.Context, req *v1.CreateEnrollmentTokenRequest) (*v1.CreateEnrollmentTokenResponse, error) {
	tok, secret, err := s.ca.CreateEnrollmentToken(ctx, ca.CreateEnrollmentTokenParams{
		CardUUID:            req.GetCardUuid(),
		Slots:               req.GetSlots(),
		Escrow9D:            req.GetEscrow_9D(),
		IssueCVC:            req.GetIssueCvc(),
		IncludeFacial:       req.GetIncludeFacial(),
		IncludeFingerprints: req.GetIncludeFingerprints(),
		RequireAttestation:  req.GetRequireAttestation(),
		TTLMinutes:          req.GetTtlMinutes(),
		Actor:               authFromCtx(ctx).subject,
	})
	if err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.CreateEnrollmentTokenResponse{Token: toProtoEnrollToken(&tok), Secret: secret}, nil
}

func (s *Server) ListEnrollmentTokens(ctx context.Context, _ *v1.Empty) (*v1.ListEnrollmentTokensResponse, error) {
	rows, err := s.ca.Queries().ListEnrollmentTokens(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.EnrollmentToken, 0, len(rows))
	for i := range rows {
		out = append(out, toProtoEnrollToken(&rows[i]))
	}
	return &v1.ListEnrollmentTokensResponse{Tokens: out}, nil
}

func (s *Server) RevokeEnrollmentToken(ctx context.Context, req *v1.IDRequest) (*v1.Empty, error) {
	if err := s.ca.RevokeEnrollmentToken(ctx, req.GetId(), authFromCtx(ctx).subject); err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.Empty{}, nil
}

func (s *Server) ListEscrowedKeys(ctx context.Context, req *v1.ListEscrowedKeysRequest) (*v1.ListEscrowedKeysResponse, error) {
	var rows []sqlcgen.EscrowedKey
	var err error
	if req.GetCardholderId() != "" {
		rows, err = s.ca.Queries().ListEscrowedKeysByCardholder(ctx, req.GetCardholderId())
	} else {
		rows, err = s.ca.Queries().ListEscrowedKeys(ctx)
	}
	if err != nil {
		return nil, toConnectErr(err)
	}
	out := make([]*v1.EscrowedKey, 0, len(rows))
	for i := range rows {
		if req.GetCardUuid() != "" && rows[i].CardUuid != req.GetCardUuid() {
			continue
		}
		out = append(out, toProtoEscrowedKey(&rows[i]))
	}
	return &v1.ListEscrowedKeysResponse{Keys: out}, nil
}

// ---------------------------------------------------------------------------
// EnrollmentService
// ---------------------------------------------------------------------------

func (s *Server) GetEnrollment(ctx context.Context, req *v1.EnrollmentTokenRequest) (*v1.EnrollmentPlan, error) {
	plan, err := s.ca.GetEnrollment(ctx, req.GetToken())
	if err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.EnrollmentPlan{
		Card:                toProtoCard(&plan.Card, plan.Cardholder.Name),
		Cardholder:          toProtoCardholder(&plan.Cardholder, false),
		Slots:               plan.Slots,
		Escrow_9D:           plan.Token.Escrow9d != 0,
		IssueCvc:            plan.Token.IssueCvc != 0,
		IncludeFacial:       plan.Token.IncludeFacial != 0,
		IncludeFingerprints: plan.Token.IncludeFingerprints != 0,
		RequireAttestation:  plan.Token.RequireAttestation != 0,
		KeyAlgorithm:        plan.KeyAlgorithm,
		MaxObjectSize:       plan.MaxObjectSize,
	}, nil
}

func (s *Server) SubmitPublicKeys(ctx context.Context, req *v1.SubmitPublicKeysRequest) (*v1.IssuedArtifacts, error) {
	inputs := make([]ca.SlotKeyInput, 0, len(req.GetKeys()))
	for _, k := range req.GetKeys() {
		inputs = append(inputs, ca.SlotKeyInput{
			Slot:                k.GetSlot(),
			SPKIDER:             k.GetSpkiDer(),
			AttestationDER:      k.GetAttestationDer(),
			AttestationChainDER: k.GetAttestationChainDer(),
		})
	}
	art, err := s.ca.SubmitPublicKeys(ctx, req.GetToken(), inputs, req.GetSmSpkiDer(), req.GetMaxObjectSize())
	if err != nil {
		return nil, toConnectErr(err)
	}
	slots := make([]*v1.IssuedSlot, 0, len(art.Slots))
	for _, sl := range art.Slots {
		slots = append(slots, &v1.IssuedSlot{
			Slot:               sl.Slot,
			CertDer:            sl.CertDER,
			Serial:             sl.Serial,
			PrivateKeyPkcs8Der: sl.PrivateKeyPKCS8DER,
		})
	}
	return &v1.IssuedArtifacts{
		Slots:           slots,
		ChuidDer:        art.CHUIDDER,
		CccDer:          art.CCCDER,
		DiscoveryDer:    art.DiscoveryDER,
		PrintedInfoDer:  art.PrintedInfoDER,
		FacialImageDer:  art.FacialImageDER,
		FingerprintsDer: art.FingerprintsDER,
		CvcDer:          art.CVCDER,
	}, nil
}

func (s *Server) CompleteEnrollment(ctx context.Context, req *v1.CompleteEnrollmentRequest) (*v1.CompleteEnrollmentResponse, error) {
	objs := make(map[uint32][]byte, len(req.GetObjects()))
	for _, o := range req.GetObjects() {
		objs[o.GetTag()] = o.GetData()
	}
	soDER, card, err := s.ca.CompleteEnrollment(ctx, req.GetToken(), objs)
	if err != nil {
		return nil, toConnectErr(err)
	}
	h, _ := s.ca.Queries().GetCardholder(ctx, card.CardholderID)
	return &v1.CompleteEnrollmentResponse{
		SecurityObjectDer: soDER,
		Card:              toProtoCard(&card, h.Name),
	}, nil
}

func (s *Server) RecoverKey(ctx context.Context, req *v1.RecoverKeyRequest) (*v1.RecoverKeyResponse, error) {
	rec, certDER, privDER, err := s.ca.RecoverKey(ctx, req.GetKeyId(), req.GetPassphrase(), authFromCtx(ctx).subject)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return &v1.RecoverKeyResponse{
		Slot:               rec.Slot,
		CertSerial:         rec.CertSerial,
		CertDer:            certDER,
		PrivateKeyPkcs8Der: privDER,
	}, nil
}

// ---------------------------------------------------------------------------
// CertificateService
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

// ---------------------------------------------------------------------------
// AuditService
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Proto converters & error mapping
// ---------------------------------------------------------------------------

func toConnectErr(err error) error {
	switch {
	case errors.Is(err, ca.ErrNotFound), errors.Is(err, sql.ErrNoRows):
		return connect.NewError(connect.CodeNotFound, err.Error())
	case errors.Is(err, ca.ErrAlreadyInitialized):
		return connect.NewError(connect.CodeAlreadyExists, err.Error())
	case errors.Is(err, ca.ErrNotInitialized), errors.Is(err, ca.ErrLocked):
		return connect.NewError(connect.CodeFailedPrecondition, err.Error())
	case errors.Is(err, ca.ErrInvalidToken):
		return connect.NewError(connect.CodeUnauthenticated, err.Error())
	default:
		return connect.NewError(connect.CodeInvalidArgument, err.Error())
	}
}

func clampInt32(v int64) int32 {
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	if v < math.MinInt32 {
		return math.MinInt32
	}
	return int32(v)
}

func toProtoConfig(c *ca.Config) *v1.PKIConfig {
	ag, _ := strconv.ParseInt(c.FASCN.AgencyCode, 10, 32)
	sy, _ := strconv.ParseInt(c.FASCN.SystemCode, 10, 32)
	return &v1.PKIConfig{
		Profile:             c.Profile.String(),
		Organization:        c.Organization,
		Country:             c.Country,
		BaseUrl:             c.BaseURL,
		PolicyArc:           c.PolicyArc,
		AgencyCode:          int32(ag),
		SystemCode:          int32(sy),
		IssuingCa:           c.IssuingCA,
		ContentSigning:      c.ContentSigning,
		CardValidityDays:    clampInt32(int64(c.Validity.Card)),
		CrlValidityDays:     clampInt32(int64(c.CRLValidityDays)),
		AttestationRootsPem: slices.Clone(c.AttestationRootsPEM),
	}
}

func toProtoAuthority(a *sqlcgen.Authority) *v1.Authority {
	return &v1.Authority{
		Name:      a.Name,
		Role:      a.Role,
		Issuer:    a.Issuer,
		Algorithm: a.Algorithm,
		IsOffline: a.IsOffline != 0,
		Serial:    a.Serial,
		NotBefore: a.NotBefore,
		NotAfter:  a.NotAfter,
		CrlNumber: a.CrlNumber,
		RevokedAt: a.RevokedAt.String,
		CertPem:   a.CertPem,
		CreatedAt: a.CreatedAt,
	}
}

func toProtoCardholder(h *sqlcgen.Cardholder, includeImage bool) *v1.Cardholder {
	out := &v1.Cardholder{
		Id:                  h.ID,
		Name:                h.Name,
		Email:               h.Email,
		Upn:                 h.Upn,
		CardholderUuid:      h.CardholderUuid,
		EmployeeAffiliation: h.EmployeeAffiliation,
		OrgAffiliation_1:    h.OrgAffiliation1,
		OrgAffiliation_2:    h.OrgAffiliation2,
		AgencySerial:        h.AgencySerial,
		HasFacialImage:      len(h.FacialImage) > 0,
		FacialMime:          h.FacialMime,
		CreatedAt:           h.CreatedAt,
		UpdatedAt:           h.UpdatedAt,
	}
	if includeImage {
		out.FacialImage = h.FacialImage
	}
	return out
}

func toProtoCard(c *sqlcgen.Card, holderName string) *v1.Card {
	return &v1.Card{
		CardUuid:       c.CardUuid,
		CardholderId:   c.CardholderID,
		CardholderName: holderName,
		FascnHex:       c.FascnHex,
		Label:          c.Label,
		Status:         c.Status,
		IssuedAt:       c.IssuedAt.String,
		ExpiresAt:      c.ExpiresAt,
		MaxObjectSize:  clampInt32(c.MaxObjectSize),
		HasCvc:         len(c.CvcDer) > 0,
		CreatedAt:      c.CreatedAt,
	}
}

func toProtoCert(c *sqlcgen.Certificate) *v1.Certificate {
	return &v1.Certificate{
		Serial:            c.Serial,
		Issuer:            c.Issuer,
		Kind:              c.Kind,
		Subject:           c.Subject,
		CardUuid:          c.CardUuid,
		CardholderId:      c.CardholderID,
		Sha256Fingerprint: c.Sha256Fingerprint,
		NotBefore:         c.NotBefore,
		NotAfter:          c.NotAfter,
		RevokedAt:         c.RevokedAt.String,
		RevocationReason:  clampInt32(c.RevocationReason.Int64),
		CertPem:           c.CertPem,
		CreatedAt:         c.CreatedAt,
	}
}

func toProtoEscrowedKey(k *sqlcgen.EscrowedKey) *v1.EscrowedKey {
	return &v1.EscrowedKey{
		Id:           k.ID,
		CardUuid:     k.CardUuid,
		CardholderId: k.CardholderID,
		Slot:         k.Slot,
		CertSerial:   k.CertSerial,
		Algorithm:    k.Algorithm,
		CreatedAt:    k.CreatedAt,
		RecoveredAt:  k.RecoveredAt.String,
	}
}

func toProtoEnrollToken(t *sqlcgen.EnrollmentToken) *v1.EnrollmentToken {
	var slots []string
	if t.SlotsCsv != "" {
		slots = strings.Split(t.SlotsCsv, ",")
	}
	return &v1.EnrollmentToken{
		Id:                  t.ID,
		CardUuid:            t.CardUuid,
		Slots:               slots,
		Escrow_9D:           t.Escrow9d != 0,
		IssueCvc:            t.IssueCvc != 0,
		IncludeFacial:       t.IncludeFacial != 0,
		IncludeFingerprints: t.IncludeFingerprints != 0,
		RequireAttestation:  t.RequireAttestation != 0,
		ExpiresAt:           t.ExpiresAt,
		UsedAt:              t.UsedAt.String,
		RevokedAt:           t.RevokedAt.String,
		CreatedAt:           t.CreatedAt,
	}
}

func toProtoAPIToken(t *sqlcgen.ApiToken) *v1.APIToken {
	return &v1.APIToken{
		Id:         t.ID,
		Name:       t.Name,
		Prefix:     t.Prefix,
		LastUsedAt: t.LastUsedAt.String,
		ExpiresAt:  t.ExpiresAt.String,
		RevokedAt:  t.RevokedAt.String,
		CreatedAt:  t.CreatedAt,
	}
}

func toProtoAudit(l *sqlcgen.AuditLog) *v1.AuditLog {
	return &v1.AuditLog{
		Id:         l.ID,
		Actor:      l.Actor,
		Action:     l.Action,
		TargetType: l.TargetType,
		TargetId:   l.TargetID,
		Detail:     l.Detail,
		CreatedAt:  l.CreatedAt,
	}
}
