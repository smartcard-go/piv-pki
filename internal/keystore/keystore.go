// Package keystore defines the cryptographic key storage and signing boundary
// for piv-pki. The default implementation (Software) stores PBES2-encrypted
// PKCS#8 keys in SQLite and seals the unlocking passphrase inside a memguard
// encrypted memory enclave. Alternative backends (TPM 2.0, PKCS#11 HSM, or
// cloud KMS) can implement Provider without changing the CA engine.
package keystore

import (
	"crypto"
	"errors"
)

// ErrLocked is returned when an operation requires an unlocked keystore.
var ErrLocked = errors.New("keystore: locked")

// Record represents a persisted authority key entry passed to Unlock.
type Record struct {
	Name      string
	IsOffline bool
	Wrapped   []byte // PBES2 PKCS#8 PEM or backend-specific key handle
}

// Provider manages wrapping, unwrapping, and signing with CA and escrowed keys.
// Implementations must never expose raw CA private key bytes over any API.
type Provider interface {
	// Unlock decrypts or loads all online authority keys using passphrase.
	Unlock(passphrase []byte, records []Record) error

	// Init seals passphrase as the active wrapping key for a freshly initialized PKI.
	Init(passphrase []byte) error

	// Lock clears all unlocked signers and seals/drops the passphrase.
	Lock()

	// IsUnlocked reports whether signing keys are currently available.
	IsUnlocked() bool

	// Wrap encrypts key using the active passphrase for storage at rest.
	Wrap(key crypto.Signer) ([]byte, error)

	// WrapWith encrypts key using an explicit passphrase (used during InitPKI).
	WrapWith(key crypto.Signer, passphrase []byte) ([]byte, error)

	// Unwrap decrypts a previously wrapped key using the active passphrase
	// (used for audited escrowed 9D key recovery).
	Unwrap(wrapped []byte) (crypto.Signer, error)

	// UnwrapWith decrypts a previously wrapped key using an explicit passphrase.
	UnwrapWith(wrapped []byte, passphrase []byte) (crypto.Signer, error)

	// Signer returns the loaded crypto.Signer for authority name.
	Signer(name string) (crypto.Signer, bool)

	// PutSigner registers a newly created signer in the unlocked cache.
	PutSigner(name string, s crypto.Signer)

	// Close releases all key material and wipes memory.
	Close()
}
