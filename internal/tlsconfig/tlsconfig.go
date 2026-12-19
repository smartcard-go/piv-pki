// Package tlsconfig provides shared TLS 1.3 configurations for piv-pki servers
// and clients.
//
// Per https://go.dev/blog/go-256ecc-pqc, CurvePreferences is intentionally left
// nil so Go 1.27.5+ defaults apply: post-quantum hybrid X25519MLKEM768 is
// preferred, 256-bit ECC (X25519/P-256) is demoted below P-384/P-521, and
// operators can enforce stricter policies via GODEBUG=tlskex=no256ecc,
// tlskex=pq, tlsauth=no256ecc, or tlsauth=pq.
package tlsconfig

import "crypto/tls"

// Server returns a TLS 1.3 server configuration using Go's default PQC-first
// key exchange and 256-bit ECC demotion policy.
func Server(clientAuth tls.ClientAuthType) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: clientAuth,
	}
}

// Client returns a TLS 1.3 client configuration using Go's default PQC-first
// key exchange and 256-bit ECC demotion policy.
func Client(insecureSkipVerify bool) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // caller-controlled for homelab --insecure
	}
}
