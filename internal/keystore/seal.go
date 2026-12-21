package keystore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

// SecretSealer is an optional interface implemented by keystore providers that
// can encrypt/decrypt small operational secrets (e.g. per-card PIV management
// keys) under the active CA unlocking passphrase.
type SecretSealer interface {
	SealData(plaintext []byte) ([]byte, error)
	OpenData(ciphertext []byte) ([]byte, error)
}

const (
	sealSaltLen  = 16
	sealNonceLen = 12
	sealIter     = 200_000
)

// SealData encrypts plaintext using AES-256-GCM with a key derived from the
// active memguard-sealed passphrase.
func (s *Software) SealData(plaintext []byte) ([]byte, error) {
	s.mu.RLock()
	enclave := s.passphrase
	unlocked := s.unlocked
	s.mu.RUnlock()
	if !unlocked || enclave == nil {
		return nil, ErrLocked
	}
	lb, err := enclave.Open()
	if err != nil {
		return nil, err
	}
	defer lb.Destroy()

	salt := make([]byte, sealSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(sha256.New, string(lb.Bytes()), salt, sealIter, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, sealNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	out := make([]byte, 0, sealSaltLen+sealNonceLen+len(ct))
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// OpenData decrypts a blob produced by SealData using the active passphrase.
func (s *Software) OpenData(blob []byte) ([]byte, error) {
	if len(blob) < sealSaltLen+sealNonceLen+16 {
		return nil, errors.New("keystore: sealed data too short")
	}
	s.mu.RLock()
	enclave := s.passphrase
	unlocked := s.unlocked
	s.mu.RUnlock()
	if !unlocked || enclave == nil {
		return nil, ErrLocked
	}
	lb, err := enclave.Open()
	if err != nil {
		return nil, err
	}
	defer lb.Destroy()

	salt := blob[:sealSaltLen]
	nonce := blob[sealSaltLen : sealSaltLen+sealNonceLen]
	ct := blob[sealSaltLen+sealNonceLen:]

	key, err := pbkdf2.Key(sha256.New, string(lb.Bytes()), salt, sealIter, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("keystore: open sealed data: %w", err)
	}
	return pt, nil
}
