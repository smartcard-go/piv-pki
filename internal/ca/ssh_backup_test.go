package ca_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
	"github.com/smartcard-go/piv-pki/internal/workflow"
)

func TestSSHCAUserAndPQCHostCerts(t *testing.T) {
	orig := pkcs8.Iterations
	pkcs8.Iterations = 1000
	t.Cleanup(func() { pkcs8.Iterations = orig })

	ctx := t.Context()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	eng, err := ca.New(ctx, sqldb)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)

	if _, _, _, err := eng.InitPKI(ctx, &ca.InitParams{
		Profile:      "piv-i",
		Organization: "SSH Test Lab",
		Country:      "SE",
		Passphrase:   "ssh-test-passphrase",
		Actor:        "admin",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Initialize Ed25519 User SSH CA and PQC mldsa44-ed25519 Host SSH CA.
	userCA, err := eng.InitSSHCA(ctx, "user", "ed25519", "admin")
	if err != nil {
		t.Fatalf("InitSSHCA user: %v", err)
	}
	hostCA, err := eng.InitSSHCA(ctx, "host", "mldsa44-ed25519", "admin")
	if err != nil {
		t.Fatalf("InitSSHCA host mldsa44-ed25519: %v", err)
	}
	if !strings.HasPrefix(hostCA.PublicKey, ssh.KeyAlgoMLDSA44Ed25519+" ") {
		t.Fatalf("expected composite ML-DSA host CA public key, got %q", hostCA.PublicKey)
	}

	// 2. Sign a P-384 user key (like a PIV 9A key) and verify with ssh.CertChecker.
	userKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	userPub, _ := ssh.NewPublicKey(userKey.Public())
	certRow, err := eng.SignSSHKey(ctx, &ca.SSHSignParams{
		CertType:   "user",
		PublicKey:  string(ssh.MarshalAuthorizedKey(userPub)),
		KeyID:      "piv-9a-test",
		Principals: []string{"christopher", "root"},
		TTL:        2 * time.Hour,
		Actor:      "admin",
	})
	if err != nil {
		t.Fatalf("SignSSHKey user: %v", err)
	}
	parsedCertPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certRow.CertAuthorized))
	if err != nil {
		t.Fatalf("parse signed SSH cert: %v", err)
	}
	parsedCert, ok := parsedCertPub.(*ssh.Certificate)
	if !ok {
		t.Fatalf("expected *ssh.Certificate, got %T", parsedCertPub)
	}
	caPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(userCA.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return ssh.FingerprintSHA256(auth) == ssh.FingerprintSHA256(caPub)
		},
	}
	if err := checker.CheckCert("christopher", parsedCert); err != nil {
		t.Fatalf("ssh.CertChecker failed: %v", err)
	}

	// 3. Re-open CA from SQLite (cold unlock) and sign a host cert with the PQC composite CA.
	eng.Close()
	eng2, err := ca.New(ctx, sqldb)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng2.Close)
	if err := eng2.Unlock(ctx, "ssh-test-passphrase"); err != nil {
		t.Fatalf("re-unlock: %v", err)
	}
	hostKey, _ := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	hostSigner, _ := ssh.NewSignerFromKey(hostKey)
	hostCertRow, err := eng2.SignSSHKey(ctx, &ca.SSHSignParams{
		CertType:   "host",
		PublicKey:  string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey())),
		Principals: []string{"srv1.home.arpa"},
		TTL:        24 * time.Hour,
		Actor:      "admin",
	})
	if err != nil {
		t.Fatalf("SignSSHKey PQC host after reload: %v", err)
	}
	if hostCertRow.CertType != "host" {
		t.Fatalf("expected host cert, got %s", hostCertRow.CertType)
	}

	// 4. Revoke user cert and check RevokedKeys output.
	if _, err := eng2.RevokeSSHCertificate(ctx, certRow.Serial, "admin"); err != nil {
		t.Fatalf("RevokeSSHCertificate: %v", err)
	}
	krl, err := eng2.SSHRevokedKeys(ctx)
	if err != nil {
		t.Fatalf("SSHRevokedKeys: %v", err)
	}
	if !strings.Contains(string(krl), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(userPub)))) {
		t.Fatalf("expected revoked SSH underlying public key in RevokedKeys output:\n%s", string(krl))
	}
}

func TestBackupAndExpiryWebhook(t *testing.T) {
	orig := pkcs8.Iterations
	pkcs8.Iterations = 1000
	t.Cleanup(func() { pkcs8.Iterations = orig })

	ctx := t.Context()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "pki.db")
	sqldb, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqldb.Close() })

	eng, err := ca.New(ctx, sqldb)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)

	if _, _, _, err := eng.InitPKI(ctx, &ca.InitParams{
		Profile:      "piv-i",
		Organization: "Backup Test Lab",
		Country:      "SE",
		Passphrase:   "backup-test-passphrase",
		Actor:        "admin",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Test online SQLite backup & 0600 permissions + pruning.
	backupDir := filepath.Join(tmp, "backups")
	var received map[string]any
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&received)
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()

	acts := &workflow.Activities{
		Engine:       eng,
		DB:           sqldb,
		BackupDir:    backupDir,
		BackupKeep:   1,
		AlertWebhook: hook.URL,
		AlertWindow:  365 * 24 * time.Hour, // matches the 90-day OCSP responder cert!
	}
	if err := acts.Backup(ctx); err != nil {
		t.Fatalf("Backup activity: %v", err)
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 backup file, got %d (err=%v)", len(entries), err)
	}
	info, err := entries[0].Info()
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected backup mode 0600, got %04o", perm)
	}

	// 2. Test expiry alert webhook firing.
	if err := acts.AlertExpiring(ctx); err != nil {
		t.Fatalf("AlertExpiring activity: %v", err)
	}
	if received == nil || received["source"] != "piv-pki" {
		t.Fatalf("expected webhook payload from piv-pki, got %#v", received)
	}
}
