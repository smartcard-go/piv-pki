package auth

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/httprate"
	"golang.org/x/time/rate"
)

type trustedProxiesCtxKey struct{}

// TrustedProxies holds CIDR prefixes of reverse proxies allowed to set
// X-Forwarded-For and X-Forwarded-Proto headers. Loopback addresses
// (127.0.0.0/8, ::1) are always trusted.
type TrustedProxies struct {
	prefixes []netip.Prefix
}

// ParseTrustedProxies parses a list of CIDR ranges or single IP addresses.
func ParseTrustedProxies(cidrs []string) (*TrustedProxies, error) {
	tp := &TrustedProxies{}
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", s, err)
			}
			tp.prefixes = append(tp.prefixes, p.Masked())
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy IP %q: %w", s, err)
			}
			tp.prefixes = append(tp.prefixes, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
		}
	}
	return tp, nil
}

// IsTrusted reports whether remoteAddr (host or host:port) is loopback or
// matches one of the configured trusted proxy CIDRs.
func (tp *TrustedProxies) IsTrusted(remoteAddr string) bool {
	addr, ok := parseRemoteIP(remoteAddr)
	if !ok {
		return false
	}
	if addr.IsLoopback() {
		return true
	}
	if tp == nil {
		return false
	}
	for _, p := range tp.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ClientIP extracts the client IP for rate limiting. X-Forwarded-For is only
// honored when r.RemoteAddr is a trusted proxy (or loopback), and is walked
// right-to-left to pick the rightmost untrusted hop so clients cannot spoof
// arbitrary left-hand X-Forwarded-For entries.
func (tp *TrustedProxies) ClientIP(r *http.Request) string {
	remoteHost := splitHost(r.RemoteAddr)
	if !tp.IsTrusted(r.RemoteAddr) {
		return remoteHost
	}
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return remoteHost
	}
	parts := strings.Split(xff, ",")
	for _, part := range slices.Backward(parts) {
		hop := strings.TrimSpace(part)
		if hop == "" {
			continue
		}
		addr, ok := parseRemoteIP(hop)
		if !ok {
			continue
		}
		if !tp.IsTrusted(addr.String()) {
			return addr.String()
		}
	}
	// All hops in X-Forwarded-For were trusted proxies; return the leftmost valid hop.
	for _, part := range parts {
		if addr, ok := parseRemoteIP(strings.TrimSpace(part)); ok {
			return addr.String()
		}
	}
	return remoteHost
}

// IsRequestSecure reports whether the request arrived over TLS directly, or
// over HTTPS terminated by a trusted reverse proxy.
func (tp *TrustedProxies) IsRequestSecure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return tp.IsTrusted(r.RemoteAddr) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// WithTrustedProxies attaches tp to the request context so auth handlers can
// validate X-Forwarded-Proto safely.
func WithTrustedProxies(tp *TrustedProxies, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), trustedProxiesCtxKey{}, tp)))
	})
}

func trustedProxiesFromCtx(ctx context.Context) *TrustedProxies {
	if v, ok := ctx.Value(trustedProxiesCtxKey{}).(*TrustedProxies); ok {
		return v
	}
	return nil
}

func splitHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return strings.TrimSpace(addr)
	}
	return host
}

func parseRemoteIP(addr string) (netip.Addr, bool) {
	host := splitHost(addr)
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// IPRateLimiter enforces per-IP token-bucket rate limits with bounded memory.
type IPRateLimiter struct {
	mu       sync.Mutex
	limiters map[string]*ipLimiterEntry
	every    time.Duration
	burst    int
}

type ipLimiterEntry struct {
	lim      *rate.Limiter
	lastSeen time.Time
}

// NewIPRateLimiter creates a per-IP limiter allowing 1 token per every with the
// given burst capacity.
func NewIPRateLimiter(every time.Duration, burst int) *IPRateLimiter {
	return &IPRateLimiter{
		limiters: make(map[string]*ipLimiterEntry),
		every:    every,
		burst:    burst,
	}
}

// Allow reports whether a request from ip is within the rate limit.
func (l *IPRateLimiter) Allow(ip string) bool {
	if ip == "" {
		ip = "local"
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.limiters == nil {
		l.limiters = make(map[string]*ipLimiterEntry)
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
		e = &ipLimiterEntry{lim: rate.NewLimiter(rate.Every(l.every), l.burst)}
		l.limiters[ip] = e
	}
	e.lastSeen = now
	return e.lim.Allow()
}

// HTTPRateLimit returns a chi-compatible HTTP middleware powered by
// github.com/go-chi/httprate using proxies.ClientIP as the rate-limit key.
func HTTPRateLimit(requestLimit int, window time.Duration, proxies *TrustedProxies) func(http.Handler) http.Handler {
	return httprate.LimitBy(requestLimit, window, func(r *http.Request) (string, error) {
		return proxies.ClientIP(r), nil
	})
}

// RateLimitMiddleware wraps next with per-IP rate limiting using proxies to
// determine the client IP.
func RateLimitMiddleware(limiter *IPRateLimiter, proxies *TrustedProxies, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !limiter.Allow(proxies.ClientIP(r)) {
			w.Header().Set("Retry-After", "6")
			http.Error(w, "too many requests; try again shortly", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
