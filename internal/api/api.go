// Package api implements the ConnectRPC v2 service handlers and auth middleware
// for piv-pki-server.
package api

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	connect "connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	connectcors "connectrpc.com/cors"
	"connectrpc.com/grpchealth/v2"
	"connectrpc.com/grpcreflect/v2"
	"connectrpc.com/otelconnect"
	"connectrpc.com/validate"
	"github.com/rs/cors"
	"golang.org/x/time/rate"

	"github.com/smartcard-go/piv-pki/gen/go/pivpki/v1/pivpkiv1connect"
	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/ca"
)

type ctxKey struct{}

type reqAuth struct {
	subject       string
	role          string
	authenticated bool
	sessionCookie string
	secure        bool
	clientIP      string
}

// WithAuthForTest attaches an authenticated admin subject to ctx for in-process testing.
func WithAuthForTest(ctx context.Context, subject string) context.Context {
	return context.WithValue(ctx, ctxKey{}, reqAuth{
		subject:       subject,
		role:          auth.RoleAdmin,
		authenticated: subject != "",
	})
}

// WithCardholderAuthForTest attaches an authenticated cardholder subject to ctx for in-process testing.
func WithCardholderAuthForTest(ctx context.Context, subject string) context.Context {
	return context.WithValue(ctx, ctxKey{}, reqAuth{
		subject:       subject,
		role:          auth.RoleCardholder,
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

var cardholderProcedures = map[string]bool{
	pivpkiv1connect.SelfServiceGetMyProfileProcedure:     true,
	pivpkiv1connect.SelfServiceRequestMyRenewalProcedure: true,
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
	pivpkiv1connect.SSHServiceName,
	pivpkiv1connect.SelfServiceName,
}

// Options configures optional ConnectRPC server features.
type Options struct {
	Reflect                bool                       // enable gRPC server reflection (v1 + v1alpha)
	CORSOrigins            []string                   // allowed cross-origin browser origins; empty = same-origin only
	RateLimit              bool                       // enable per-IP rate limiting on auth and enrollment RPCs
	OIDCEnabled            bool                       // advertise OpenID Connect browser login in AuthService.Status
	OIDCDisplayName        string                     // button label for OIDC login
	HasWebAuthnCredentials func(context.Context) bool // reports whether passkey login should be advertised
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
	pivpkiv1connect.RegisterSSHServiceHandler(cs, s)
	pivpkiv1connect.RegisterSelfServiceHandler(cs, s)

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
		if r.TLS != nil {
			hdr.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/pivpki.v1.") {
			hdr.Set("Cache-Control", "no-store")
		}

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
		if subj, role, ok := s.auth.AuthenticateWithRole(r.Context(), r); ok {
			ra.subject = subj
			ra.role = role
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
		ra := authFromCtx(ctx)
		if !ra.authenticated {
			return connect.NewError(connect.CodeUnauthenticated, "authentication required")
		}
		if ra.role != auth.RoleAdmin && !cardholderProcedures[spec.Procedure] {
			return connect.NewError(connect.CodePermissionDenied, "administrator privileges required")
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
