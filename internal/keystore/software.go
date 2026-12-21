package keystore

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"sync"

	"github.com/awnumar/memguard"

	"github.com/smartcard-go/piv-pki/internal/pkcs8"
)

// Software is a pure-Go Provider backed by PBES2 PKCS#8 (PBKDF2-HMAC-SHA-256 +
// AES-256-CBC) at rest and a memguard encrypted enclave for the passphrase in RAM.
type Software struct {
	mu         sync.RWMutex
	passphrase *memguard.Enclave
	signers    map[string]crypto.Signer
	unlocked   bool
	tpmDevice  string
}

// NewSoftware constructs a locked Software keystore.
func NewSoftware() *Software {
	return &Software{
		signers: make(map[string]crypto.Signer),
	}
}

// SetTPMDevice configures the TPM 2.0 device path used when loading
// hardware-backed TPMKeyBlob authority keys.
func (s *Software) SetTPMDevice(devicePath string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tpmDevice = devicePath
}

// Init seals passphrase and marks the keystore unlocked (for fresh InitPKI).
func (s *Software) Init(passphrase []byte) error {
	if len(passphrase) == 0 {
		return errors.New("keystore: empty passphrase")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.passphrase = memguard.NewEnclave(bytes.Clone(passphrase))
	s.unlocked = true
	return nil
}

// Unlock decrypts all online authority records into memory using passphrase,
// and loads any hardware-backed TPM 2.0 signing key blobs.
func (s *Software) Unlock(passphrase []byte, records []Record) error {
	if len(passphrase) == 0 {
		return errors.New("keystore: empty passphrase")
	}
	s.mu.RLock()
	tpmDev := s.tpmDevice
	s.mu.RUnlock()

	loaded := make(map[string]crypto.Signer, len(records))
	for _, r := range records {
		if r.IsOffline || len(bytes.TrimSpace(r.Wrapped)) == 0 {
			continue
		}
		var (
			signer crypto.Signer
			err    error
		)
		if IsTPMKeyBlob(r.Wrapped) {
			signer, err = LoadTPMKey(tpmDev, r.Wrapped)
		} else {
			signer, err = pkcs8.Decrypt(r.Wrapped, passphrase)
		}
		if err != nil {
			return fmt.Errorf("keystore: unlock %s: %w", r.Name, err)
		}
		loaded[r.Name] = signer
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.passphrase = memguard.NewEnclave(bytes.Clone(passphrase))
	s.signers = loaded
	s.unlocked = true
	return nil
}

// Lock drops the passphrase enclave and all cached signers.
func (s *Software) Lock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.passphrase = nil
	clear(s.signers)
	s.unlocked = false
}

// Close is an alias for Lock.
func (s *Software) Close() { s.Lock() }

// IsUnlocked reports whether the keystore is currently unlocked.
func (s *Software) IsUnlocked() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.unlocked
}

// Wrap encrypts key with the active passphrase.
func (s *Software) Wrap(key crypto.Signer) ([]byte, error) {
	s.mu.RLock()
	enc := s.passphrase
	s.mu.RUnlock()
	if enc == nil {
		return nil, ErrLocked
	}
	buf, err := enc.Open()
	if err != nil {
		return nil, err
	}
	defer buf.Destroy()
	return pkcs8.Encrypt(key, buf.Bytes())
}

// WrapWith encrypts key with an explicit passphrase.
func (*Software) WrapWith(key crypto.Signer, passphrase []byte) ([]byte, error) {
	return pkcs8.Encrypt(key, passphrase)
}

// Unwrap decrypts wrapped with the active passphrase.
func (s *Software) Unwrap(wrapped []byte) (crypto.Signer, error) {
	s.mu.RLock()
	enc := s.passphrase
	s.mu.RUnlock()
	if enc == nil {
		return nil, ErrLocked
	}
	buf, err := enc.Open()
	if err != nil {
		return nil, err
	}
	defer buf.Destroy()
	return pkcs8.Decrypt(wrapped, buf.Bytes())
}

// UnwrapWith decrypts wrapped with an explicit passphrase.
func (*Software) UnwrapWith(wrapped, passphrase []byte) (crypto.Signer, error) {
	return pkcs8.Decrypt(wrapped, passphrase)
}

// Signer returns the loaded crypto.Signer for authority name.
func (s *Software) Signer(name string) (crypto.Signer, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	signer, ok := s.signers[name]
	return signer, ok
}

// PutSigner caches a signer in memory under name.
func (s *Software) PutSigner(name string, signer crypto.Signer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signers[name] = signer
}
