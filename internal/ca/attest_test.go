package ca_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
)

func TestOfflineRootImportIssuingCert(t *testing.T) {
	orig := pkcs8.Iterations
	pkcs8.Iterations = 1000
	t.Cleanup(func() { pkcs8.Iterations = orig })

	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	// Create offline Root CA outside the server.
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Offline Root CA", Organization: []string{"Offline Lab"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootCert, err := pki.SignCertificate(rootTmpl, rootTmpl, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootCert.Raw}))

	eng, err := ca.New(ctx, sqldb)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	_, auths, csrPEM, err := eng.InitPKI(ctx, &ca.InitParams{
		Profile:            "piv-i",
		Organization:       "Offline Lab",
		Country:            "SE",
		BaseURL:            "http://pki.example.test",
		Passphrase:         "offline-root-passphrase",
		OfflineRootCertPEM: rootPEM,
		Actor:              "test",
	})
	if err != nil {
		t.Fatalf("InitPKI offline: %v", err)
	}
	if len(auths) != 2 || csrPEM == "" {
		t.Fatalf("expected 2 authorities and non-empty CSR, got %d auths", len(auths))
	}

	// Re-download pending Issuing CA CSR on demand.
	csrData, csrFile, csrCT, err := eng.ExportBundle(ctx, "issuing", "csr")
	if err != nil || csrFile != "issuing.csr.pem" || csrCT != "application/pkcs10" || len(csrData) == 0 {
		t.Fatalf("ExportBundle csr: file=%q ct=%q len=%d err=%v", csrFile, csrCT, len(csrData), err)
	}

	// Reject importing a certificate signed by an unrelated root CA.
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongRootCert, err := pki.SignCertificate(rootTmpl, rootTmpl, wrongKey.Public(), wrongKey)
	if err != nil {
		t.Fatal(err)
	}
	csrBlock, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	issTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               csr.Subject,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	badIssuerCert, err := pki.SignCertificate(issTmpl, wrongRootCert, csr.PublicKey, wrongKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.ImportIssuingCert(ctx, "issuing", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: badIssuerCert.Raw})), "test"); err == nil {
		t.Fatal("expected error importing cert signed by wrong issuer")
	}

	// Sign the Issuing CA CSR with the real offline Root CA and import it.
	issCert, err := pki.SignCertificate(issTmpl, rootCert, csr.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	issPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issCert.Raw}))
	issRow, created, err := eng.ImportIssuingCert(ctx, "issuing", issPEM, "test")
	if err != nil {
		t.Fatalf("ImportIssuingCert: %v", err)
	}
	if issRow.CertPem == "" || len(created) != 2 {
		t.Fatalf("expected active issuing cert + 2 bootstrapped authorities (content-signing + OCSP), got cert=%v created=%d", issRow.CertPem != "", len(created))
	}

	// Verify CRLs were generated for issuing CA.
	crls, err := eng.ListCRLs(ctx)
	if err != nil || len(crls) == 0 {
		t.Fatalf("expected initial issuing CRL, got %d err=%v", len(crls), err)
	}
}

func TestAttestationVerification(t *testing.T) {
	orig := pkcs8.Iterations
	pkcs8.Iterations = 1000
	t.Cleanup(func() { pkcs8.Iterations = orig })

	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	eng, err := ca.New(ctx, sqldb)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	if _, _, _, err := eng.InitPKI(ctx, &ca.InitParams{
		Profile:      "piv-i",
		Organization: "Attest Lab",
		Country:      "SE",
		BaseURL:      "http://pki.example.test",
		Passphrase:   "attest-passphrase",
		Actor:        "test",
	}); err != nil {
		t.Fatal(err)
	}

	// Build a 3-tier hardware attestation hierarchy: AttestRoot -> DeviceInterm -> SlotLeaf.
	now := time.Now().UTC()
	attRootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	attRootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Hardware Attestation Root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	attRoot, err := pki.SignCertificate(attRootTmpl, attRootTmpl, attRootKey.Public(), attRootKey)
	if err != nil {
		t.Fatal(err)
	}
	attRootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: attRoot.Raw}))

	devKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	devTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "Device Attestation Intermediate"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	devCert, err := pki.SignCertificate(devTmpl, attRoot, devKey.Public(), attRootKey)
	if err != nil {
		t.Fatal(err)
	}

	// Configure trusted attestation root.
	cfg, err := eng.SetAttestationRoots(ctx, []string{attRootPEM}, "test")
	if err != nil {
		t.Fatalf("SetAttestationRoots: %v", err)
	}
	if len(cfg.AttestationRootsPEM) != 1 {
		t.Fatalf("expected 1 attestation root, got %d", len(cfg.AttestationRootsPEM))
	}

	holder, err := eng.CreateCardholder(ctx, &sqlcgen.InsertCardholderParams{Name: "Bob"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	card, err := eng.CreateCard(ctx, holder.ID, "Attested Token", 365, 0, "test")
	if err != nil {
		t.Fatal(err)
	}

	// Generate slot 9A key and its attestation leaf signed by device intermediate.
	slotKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	slotSPKI, _ := x509.MarshalPKIXPublicKey(slotKey.Public())
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(102),
		Subject:      pkix.Name{CommonName: "PIV Slot 9a Attestation"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	leafCert, err := pki.SignCertificate(leafTmpl, devCert, slotKey.Public(), devKey)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Token requiring attestation must reject missing attestation.
	_, secret1, err := eng.CreateEnrollmentToken(ctx, ca.CreateEnrollmentTokenParams{
		CardUUID:           card.CardUuid,
		Slots:              []string{"9a"},
		RequireAttestation: true,
		Actor:              "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SubmitPublicKeys(ctx, secret1, []ca.SlotKeyInput{{Slot: "9a", SPKIDER: slotSPKI}}, nil, 0); err == nil {
		t.Fatal("expected error when attestation is required but missing")
	}

	// 2. Token requiring attestation must accept valid 3-tier chain.
	_, secret2, err := eng.CreateEnrollmentToken(ctx, ca.CreateEnrollmentTokenParams{
		CardUUID:           card.CardUuid,
		Slots:              []string{"9a"},
		RequireAttestation: true,
		Actor:              "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	art, err := eng.SubmitPublicKeys(ctx, secret2, []ca.SlotKeyInput{{
		Slot:                "9a",
		SPKIDER:             slotSPKI,
		AttestationDER:      leafCert.Raw,
		AttestationChainDER: [][]byte{devCert.Raw},
	}}, nil, 0)
	if err != nil {
		t.Fatalf("SubmitPublicKeys with valid attestation: %v", err)
	}
	if len(art.Slots) != 1 {
		t.Fatalf("expected 1 issued slot, got %d", len(art.Slots))
	}

	// 3. Mismatched public key in attestation leaf must be rejected even when optional.
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherSPKI, _ := x509.MarshalPKIXPublicKey(otherKey.Public())
	_, secret3, err := eng.CreateEnrollmentToken(ctx, ca.CreateEnrollmentTokenParams{
		CardUUID: card.CardUuid,
		Slots:    []string{"9a"},
		Actor:    "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SubmitPublicKeys(ctx, secret3, []ca.SlotKeyInput{{
		Slot:                "9a",
		SPKIDER:             otherSPKI,
		AttestationDER:      leafCert.Raw,
		AttestationChainDER: [][]byte{devCert.Raw},
	}}, nil, 0); err == nil {
		t.Fatal("expected error when attestation public key mismatches submitted SPKI")
	}
}
