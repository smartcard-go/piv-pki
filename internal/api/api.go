// Package api implements the ConnectRPC v2 service handlers and auth middleware
// for piv-pki-server.
package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	connect "connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	connectcors "connectrpc.com/cors"
	"connectrpc.com/grpchealth/v2"
	"connectrpc.com/grpcreflect/v2"
	"connectrpc.com/otelconnect"
	"connectrpc.com/validate"
	"github.com/rs/cors"

	"github.com/smartcard-go/piv-pki/gen/go/pivpki/v1/pivpkiv1connect"
	"github.com/smartcard-go/piv-pki/internal/auth"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/notify"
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
	Reflect                bool                                       // enable gRPC server reflection (v1 + v1alpha)
	CORSOrigins            []string                                   // allowed cross-origin browser origins; empty = same-origin only
	RateLimit              bool                                       // enable per-IP rate limiting on auth and enrollment RPCs
	TrustedProxies         *auth.TrustedProxies                       // reverse proxy CIDRs allowed to set X-Forwarded-For / X-Forwarded-Proto
	ScriptCSPHashes        []string                                   // 'sha256-...' hashes of allowed inline bootstrap scripts (no 'unsafe-inline')
	OIDCEnabled            bool                                       // advertise OpenID Connect browser login in AuthService.Status
	OIDCDisplayName        string                                     // button label for OIDC login
	HasWebAuthnCredentials func(context.Context) bool                 // reports whether passkey login should be advertised
	Notify                 func(context.Context, *notify.Event) error // durable notification dispatcher (e.g. Temporal NotifyWorkflow)
}

// Server wraps the CA engine and authenticator and implements all ConnectRPC v2 services.
type Server struct {
	ca      *ca.Engine
	auth    auth.Authenticator
	opts    Options
	limiter *auth.IPRateLimiter
}

func (s *Server) notifyEvent(ctx context.Context, severity, title, summary string) {
	if s.opts.Notify == nil {
		return
	}
	_ = s.opts.Notify(ctx, &notify.Event{
		Source:   "piv-pki",
		Title:    title,
		Summary:  summary,
		Severity: severity,
		SentAt:   time.Now().UTC(),
		Count:    1,
	})
}

// New constructs a Server with optional ConnectRPC server configuration.
func New(engine *ca.Engine, authMgr auth.Authenticator, opts ...Options) *Server {
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	return &Server{
		ca:      engine,
		auth:    authMgr,
		opts:    o,
		limiter: auth.NewIPRateLimiter(6*time.Second, 15),
	}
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

	scriptSrc := "'self'"
	if len(s.opts.ScriptCSPHashes) > 0 {
		scriptSrc += " " + strings.Join(s.opts.ScriptCSPHashes, " ")
	}
	cspHeader := "default-src 'self'; script-src " + scriptSrc + "; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"

	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := w.Header()
		hdr.Set("X-Content-Type-Options", "nosniff")
		hdr.Set("X-Frame-Options", "DENY")
		hdr.Set("Referrer-Policy", "no-referrer")
		hdr.Set("Content-Security-Policy", cspHeader)
		if r.TLS != nil {
			hdr.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/pivpki.v1.") {
			hdr.Set("Cache-Control", "no-store")
		}

		ra := reqAuth{
			secure:   s.opts.TrustedProxies.IsRequestSecure(r),
			clientIP: s.opts.TrustedProxies.ClientIP(r),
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
			if !s.limiter.Allow(ip) {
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
