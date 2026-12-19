package tlsconfig_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/smartcard-go/piv-pki/internal/tlsconfig"
)

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestTLS13PQCNegotiationAndTLS12Rejection(t *testing.T) {
	srvCfg := tlsconfig.Server(tls.NoClientCert)
	if srvCfg.CurvePreferences != nil {
		t.Fatalf("CurvePreferences must be nil to respect Go PQC defaults, got %v", srvCfg.CurvePreferences)
	}
	srvCfg.Certificates = []tls.Certificate{selfSignedCert(t)}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	ctx := t.Context()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.(*tls.Conn).HandshakeContext(ctx)
			}(c)
		}
	}()

	// 1. PQC TLS 1.3 client negotiates TLS 1.3 + X25519MLKEM768.
	dialer := &tls.Dialer{Config: tlsconfig.Client(true)}
	conn, err := dialer.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("TLS 1.3 PQC dial failed: %v", err)
	}
	st := conn.(*tls.Conn).ConnectionState()
	_ = conn.Close()
	if st.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got 0x%x", st.Version)
	}
	if st.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("expected X25519MLKEM768, got %s", st.CurveID)
	}

	// 2. TLS 1.2-only client must be rejected.
	legacyDialer := &tls.Dialer{
		Config: &tls.Config{
			MaxVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		},
	}
	if c, err := legacyDialer.DialContext(ctx, "tcp", ln.Addr().String()); err == nil {
		_ = c.Close()
		t.Fatal("expected TLS 1.2 client to be rejected")
	}
}
