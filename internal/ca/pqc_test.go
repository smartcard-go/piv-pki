package ca_test

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"testing"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
	"github.com/smartcard-go/piv-pki/internal/tlsconfig"
)

func TestPQCIssuingCAAndEndToEndMLDSATLS13(t *testing.T) {
	orig := pkcs8.Iterations
	pkcs8.Iterations = 1000
	t.Cleanup(func() { pkcs8.Iterations = orig })

	ctx := t.Context()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	// 1. Verify ML-DSA-87 key generation + PBES2 PKCS#8 round-trip.
	k87, err := pki.MLDSA87.Generate()
	if err != nil {
		t.Fatalf("MLDSA87.Generate: %v", err)
	}
	enc, err := pkcs8.Encrypt(k87, []byte("pqc-passphrase"))
	if err != nil {
		t.Fatalf("pkcs8.Encrypt ML-DSA-87: %v", err)
	}
	dec, err := pkcs8.Decrypt(enc, []byte("pqc-passphrase"))
	if err != nil {
		t.Fatalf("pkcs8.Decrypt ML-DSA-87: %v", err)
	}
	if _, ok := dec.(*mldsa.PrivateKey); !ok {
		t.Fatalf("expected *mldsa.PrivateKey, got %T", dec)
	}

	// 2. Initialize PKI and create an ML-DSA-65 subordinate Issuing CA (made default).
	eng, err := ca.New(ctx, sqldb)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	_, auths, _, err := eng.InitPKI(ctx, &ca.InitParams{
		Profile:      "piv-i",
		Organization: "PQC Homelab",
		Country:      "SE",
		BaseURL:      "http://pki.example.test",
		Passphrase:   "pqc-homelab-passphrase",
		Actor:        "test",
	})
	if err != nil {
		t.Fatalf("InitPKI: %v", err)
	}

	pqcIssuing, err := eng.CreateIssuingCA(ctx, "issuing-pqc", "root", "mldsa65", true, "test")
	if err != nil {
		t.Fatalf("CreateIssuingCA mldsa65: %v", err)
	}
	if pqcIssuing.Algorithm != "mldsa65" {
		t.Fatalf("expected algorithm mldsa65, got %q", pqcIssuing.Algorithm)
	}

	// 3. Issue an ML-DSA-65 TLS server certificate from the ML-DSA-65 Issuing CA.
	srvKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: "pqc.localhost"},
		DNSNames:    []string{"localhost", "pqc.localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	certRow, err := eng.IssueCSR(ctx, csrPEM, "tls-server", 90, "test")
	if err != nil {
		t.Fatalf("IssueCSR ML-DSA-65: %v", err)
	}

	// 4. Verify the ML-DSA-65 Issuing CA's CRL parses and verifies against its cert.
	crlRow, err := eng.LatestCRL(ctx, "issuing-pqc", false)
	if err != nil {
		t.Fatalf("LatestCRL issuing-pqc: %v", err)
	}
	crl, err := x509.ParseRevocationList(crlRow.Der)
	if err != nil {
		t.Fatalf("ParseRevocationList: %v", err)
	}
	issBlock, _ := pem.Decode([]byte(pqcIssuing.CertPem))
	issCert, err := x509.ParseCertificate(issBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := crl.CheckSignatureFrom(issCert); err != nil {
		t.Fatalf("ML-DSA-65 CRL signature check failed: %v", err)
	}

	// 5. Full end-to-end PQC TLS 1.3 handshake: X25519MLKEM768 + ML-DSA-65 cert verified against Root CA.
	leafBlock, _ := pem.Decode([]byte(certRow.CertPem))
	rootPool := x509.NewCertPool()
	rootPool.AppendCertsFromPEM([]byte(auths[0].CertPem))

	srvTLS := tlsconfig.Server(tls.NoClientCert)
	srvTLS.Certificates = []tls.Certificate{{
		Certificate: [][]byte{leafBlock.Bytes, issCert.Raw},
		PrivateKey:  srvKey,
	}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func(c context.Context) {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer func() { _ = raw.Close() }()
				_ = raw.(*tls.Conn).HandshakeContext(c)
			}(conn)
		}
	}(ctx)

	cliTLS := tlsconfig.Client(false)
	cliTLS.RootCAs = rootPool
	cliTLS.ServerName = "pqc.localhost"
	conn, err := (&tls.Dialer{Config: cliTLS}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("full PQC TLS 1.3 dial failed: %v", err)
	}
	st := conn.(*tls.Conn).ConnectionState()
	_ = conn.Close()
	if st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("unexpected TLS state: version=0x%x curve=%s", st.Version, st.CurveID)
	}
	if _, ok := st.PeerCertificates[0].PublicKey.(*mldsa.PublicKey); !ok {
		t.Fatalf("expected ML-DSA peer cert, got %T", st.PeerCertificates[0].PublicKey)
	}
}
