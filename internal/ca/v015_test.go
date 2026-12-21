package ca

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/smartcard-go/piv-pki/internal/db"
)

func TestBackupAgeAndPrune(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	eng, err := New(ctx, sqldb)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)

	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	dest := filepath.Join(dir, "piv-pki-backup-20261221T120000Z.db.age")
	if err := eng.BackupAge(ctx, sqldb, dest, []string{id.Recipient().String()}); err != nil {
		t.Fatalf("BackupAge: %v", err)
	}

	// Decrypt and verify SQLite header.
	f, err := os.Open(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	r, err := age.Decrypt(f, id)
	if err != nil {
		t.Fatalf("age.Decrypt: %v", err)
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read decrypted backup: %v", err)
	}
	if !bytes.HasPrefix(plain, []byte("SQLite format 3\x00")) {
		t.Fatal("decrypted backup does not start with SQLite header")
	}

	// Create a second .db.age file and prune to keep=1.
	dest2 := filepath.Join(dir, "piv-pki-backup-20261221T130000Z.db.age")
	if err := eng.BackupAge(ctx, sqldb, dest2, []string{id.Recipient().String()}); err != nil {
		t.Fatalf("BackupAge 2: %v", err)
	}
	if err := PruneBackups(dir, 1); err != nil {
		t.Fatalf("PruneBackups: %v", err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("expected older backup %s to be pruned", dest)
	}
	if _, err := os.Stat(dest2); err != nil {
		t.Fatalf("expected newer backup %s to remain: %v", dest2, err)
	}
}

func TestVerifyMTLSClientCertAndRevocation(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	eng, err := New(ctx, sqldb)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)

	if _, _, _, err := eng.InitPKI(ctx, &InitParams{
		Profile:      "piv-i",
		Organization: "Test mTLS Org",
		BaseURL:      "http://pki.example.test",
		Passphrase:   "test-passphrase-1234",
		Actor:        "test",
	}); err != nil {
		t.Fatal(err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: "Alice Admin"},
		EmailAddresses: []string{"alice@example.test"},
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	rec, err := eng.IssueCSR(ctx, csrPEM, "tls-client", 30, "test")
	if err != nil {
		t.Fatalf("IssueCSR: %v", err)
	}
	leaf, err := parseCertPEM(rec.CertPem)
	if err != nil {
		t.Fatal(err)
	}

	subj, role, ok := eng.VerifyMTLSClientCert(ctx, leaf)
	if !ok || subj != "alice@example.test" || role != "cardholder" {
		t.Fatalf("VerifyMTLSClientCert = (%q, %q, %v), want (alice@example.test, cardholder, true)", subj, role, ok)
	}

	// Revoke the certificate and confirm mTLS immediately rejects it.
	if _, err := eng.RevokeCertificate(ctx, rec.Serial, 1, "test"); err != nil {
		t.Fatalf("RevokeCertificate: %v", err)
	}
	if _, _, ok := eng.VerifyMTLSClientCert(ctx, leaf); ok {
		t.Fatal("expected revoked client certificate to be rejected by VerifyMTLSClientCert")
	}
}

func TestAttestationExtensionsAndPolicy(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "YubiKey PIV Attestation"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{
			{Id: oidYubicoFirmware, Value: []byte{5, 7, 1}},
			{Id: oidYubicoSerial, Value: []byte{0x02, 0x03, 0xBC, 0x61, 0x4E}}, // 12345678
			{Id: oidYubicoPolicy, Value: []byte{3, 3}},                         // PIN=always, Touch=cached
			{Id: oidYubicoFormFactor, Value: []byte{0x03}},                     // USB-C
			{Id: oidYubicoFIPS, Value: []byte{}},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	info := ParseAttestationInfo(cert)
	if info.Firmware != "5.7.1" || info.Serial != 12345678 || info.PINPolicy != "always" || info.TouchPolicy != "cached" || !info.FIPS {
		t.Fatalf("unexpected AttestationInfo: %+v", info)
	}
	if err := VerifyAttestationPolicy(info, "always", "cached"); err != nil {
		t.Fatalf("expected policy always/cached to pass: %v", err)
	}
	if err := VerifyAttestationPolicy(info, "always", "always"); err == nil {
		t.Fatal("expected policy always/always to fail when touch=cached")
	}
}
