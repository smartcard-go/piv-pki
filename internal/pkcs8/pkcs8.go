// Package pkcs8 encrypts and decrypts private keys as PKCS #8
// EncryptedPrivateKeyInfo (RFC 5958 / RFC 8018 PBES2: PBKDF2-HMAC-SHA-256 +
// AES-256-CBC) powered by github.com/youmark/pkcs8, interoperable with OpenSSL.
package pkcs8

import (
	"crypto"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"

	ypkcs8 "github.com/youmark/pkcs8"
	"golang.org/x/crypto/ssh"
)

// PEMType is the PEM block type of an encrypted private key.
const PEMType = "ENCRYPTED PRIVATE KEY"

// Iterations is PBKDF2's work for Encrypt: what OWASP recommends for
// HMAC-SHA-256. Tests lower it; Decrypt takes the count the key was
// encrypted with (capped at maxIterations to prevent CPU DoS).
var Iterations = 600_000

const maxIterations = 10_000_000

var (
	oidPBES2      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

// ErrPassphrase is a key that the passphrase does not decrypt.
var ErrPassphrase = errors.New("pkcs8: the passphrase does not decrypt the key")

type encryptedPrivateKeyInfo struct {
	Algorithm     pkix.AlgorithmIdentifier
	EncryptedData []byte
}

type pbes2Params struct {
	KeyDerivationFunc pkix.AlgorithmIdentifier
	EncryptionScheme  pkix.AlgorithmIdentifier
}

type pbkdf2Params struct {
	Salt           []byte
	IterationCount int
	KeyLength      int `asn1:"optional"`
	PRF            pkix.AlgorithmIdentifier
}

// Encrypt encodes key as PKCS #8 EncryptedPrivateKeyInfo (PBKDF2-HMAC-SHA-256 +
// AES-256-CBC) via github.com/youmark/pkcs8 and PEM-encodes it.
// OpenSSH composite keys (e.g. ssh-mldsa44-ed25519) are encrypted as OpenSSH
// passphrase-protected private keys.
func Encrypt(key crypto.Signer, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("pkcs8: an empty passphrase")
	}
	if _, ok := key.(*ssh.CompositePrivateKey); ok {
		blk, err := ssh.MarshalPrivateKeyWithPassphrase(key, "", passphrase)
		if err != nil {
			return nil, err
		}
		return pem.EncodeToMemory(blk), nil
	}
	der, err := ypkcs8.MarshalPrivateKey(key, passphrase, &ypkcs8.Opts{
		Cipher: ypkcs8.AES256CBC,
		KDFOpts: ypkcs8.PBKDF2Opts{
			SaltSize:       16,
			IterationCount: Iterations,
			HMACHash:       crypto.SHA256,
		},
	})
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: PEMType, Bytes: der}), nil
}

// Decrypt decrypts b, an ENCRYPTED PRIVATE KEY PEM block (via
// github.com/youmark/pkcs8) or passphrase-protected OPENSSH PRIVATE KEY.
func Decrypt(b, passphrase []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("pkcs8: no %s PEM block", PEMType)
	}
	if block.Type == "OPENSSH PRIVATE KEY" {
		raw, err := ssh.ParseRawPrivateKeyWithPassphrase(b, passphrase)
		if err != nil {
			return nil, ErrPassphrase
		}
		signer, ok := raw.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("pkcs8: decrypted OpenSSH key %T is not a crypto.Signer", raw)
		}
		return signer, nil
	}
	if block.Type != PEMType {
		return nil, fmt.Errorf("pkcs8: no %s PEM block", PEMType)
	}
	if err := checkPBKDF2Bounds(block.Bytes); err != nil {
		return nil, err
	}
	key, err := ypkcs8.ParsePKCS8PrivateKey(block.Bytes, passphrase)
	if err != nil {
		return nil, ErrPassphrase
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("pkcs8: a %T cannot sign", key)
	}
	return signer, nil
}

// checkPBKDF2Bounds enforces a sane iteration-count cap, minimum salt length,
// and strict ASN.1 boundaries on PBES2/PBKDF2 blobs before delegating decryption
// to youmark/pkcs8.
func checkPBKDF2Bounds(der []byte) error {
	var info encryptedPrivateKeyInfo
	if rest, err := asn1.Unmarshal(der, &info); err != nil || len(rest) > 0 {
		return fmt.Errorf("pkcs8: malformed EncryptedPrivateKeyInfo: %w", err)
	}
	if !info.Algorithm.Algorithm.Equal(oidPBES2) {
		return nil
	}
	var params pbes2Params
	if rest, err := asn1.Unmarshal(info.Algorithm.Parameters.FullBytes, &params); err != nil || len(rest) > 0 {
		return fmt.Errorf("pkcs8: malformed PBES2 parameters: %w", err)
	}
	if !params.KeyDerivationFunc.Algorithm.Equal(oidPBKDF2) {
		return nil
	}
	var kdf pbkdf2Params
	if rest, err := asn1.Unmarshal(params.KeyDerivationFunc.Parameters.FullBytes, &kdf); err != nil || len(rest) > 0 {
		return fmt.Errorf("pkcs8: malformed PBKDF2 parameters: %w", err)
	}
	if len(kdf.Salt) < 8 {
		return fmt.Errorf("pkcs8: PBKDF2 salt of %d bytes is too short (minimum 8)", len(kdf.Salt))
	}
	if kdf.IterationCount <= 0 || kdf.IterationCount > maxIterations {
		return fmt.Errorf("pkcs8: PBKDF2 iteration count %d is out of range (1..%d)", kdf.IterationCount, maxIterations)
	}
	return nil
}
