// Package tlsconfig provides shared TLS 1.3 configurations with post-quantum
// hybrid key exchange (ML-KEM) prioritized across piv-pki servers and clients.
package tlsconfig

import "crypto/tls"

// CurvePreferences prioritizes post-quantum hybrid and pure ML-KEM key
// exchanges, with classical ECDHE groups as fallback for non-PQC peers.
var CurvePreferences = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.SecP256r1MLKEM768,
	tls.MLKEM1024,
	tls.X25519,
	tls.CurveP384,
	tls.CurveP256,
}

// Server returns a TLS 1.3 server configuration with PQC key exchange enabled.
func Server(clientAuth tls.ClientAuthType) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		ClientAuth:       clientAuth,
		CurvePreferences: CurvePreferences,
	}
}

// Client returns a TLS 1.3 client configuration with PQC key exchange enabled.
func Client(insecureSkipVerify bool) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   CurvePreferences,
		InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // caller-controlled for homelab --insecure
	}
}
