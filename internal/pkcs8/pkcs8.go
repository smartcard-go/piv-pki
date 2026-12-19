// Package pkcs8 encrypts and decrypts private keys as PKCS #8
// EncryptedPrivateKeyInfo, RFC 5958, with PBES2, RFC 8018: PBKDF2 with
// HMAC-SHA-256 and AES-256-CBC, as `openssl pkcs8 -topk8 -v2 aes-256-cbc`
// writes it, so that OpenSSL opens what it writes.
package pkcs8

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// PEMType is the PEM block type of an encrypted private key.
const PEMType = "ENCRYPTED PRIVATE KEY"

// Iterations is PBKDF2's work for Encrypt: what OWASP recommends for
// HMAC-SHA-256. Tests lower it; Decrypt takes the count the key was
// encrypted with.
var Iterations = 600_000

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

// Encrypt is key, as PKCS #8, encrypted with passphrase and PEM-encoded.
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
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	salt, iv := make([]byte, 16), make([]byte, aes.BlockSize)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(iv)
	k, err := pbkdf2.Key(sha256.New, string(passphrase), salt, Iterations, 32)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	padded := pad(der, aes.BlockSize)
	defer clear(padded)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)

	kdf, err := asn1.Marshal(pbkdf2Params{
		Salt:           salt,
		IterationCount: Iterations,
		PRF:            pkix.AlgorithmIdentifier{Algorithm: oidHMACSHA256, Parameters: asn1.NullRawValue},
	})
	if err != nil {
		return nil, err
	}
	ivDER, err := asn1.Marshal(iv)
	if err != nil {
		return nil, err
	}
	params, err := asn1.Marshal(pbes2Params{
		KeyDerivationFunc: pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: kdf}},
		EncryptionScheme:  pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}},
	})
	if err != nil {
		return nil, err
	}
	info, err := asn1.Marshal(encryptedPrivateKeyInfo{
		Algorithm:     pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: params}},
		EncryptedData: ciphertext,
	})
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: PEMType, Bytes: info}), nil
}

// Decrypt is the private key in b, an ENCRYPTED PRIVATE KEY PEM block (or
// passphrase-protected OPENSSH PRIVATE KEY), decrypted with passphrase.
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
	kdf, iv, encrypted, err := parsePBES2(block.Bytes)
	if err != nil {
		return nil, err
	}
	k, err := pbkdf2.Key(sha256.New, string(passphrase), kdf.Salt, kdf.IterationCount, 32)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	c, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	der := make([]byte, len(encrypted))
	defer clear(der)
	cipher.NewCBCDecrypter(c, iv).CryptBlocks(der, encrypted)
	der, ok := unpad(der, aes.BlockSize)
	if !ok {
		return nil, ErrPassphrase
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, ErrPassphrase // a wrong passphrase decrypts to noise
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("pkcs8: a %T cannot sign", key)
	}
	return signer, nil
}

func parsePBES2(der []byte) (kdf pbkdf2Params, iv, encrypted []byte, err error) {
	var info encryptedPrivateKeyInfo
	if rest, err := asn1.Unmarshal(der, &info); err != nil || len(rest) > 0 {
		return pbkdf2Params{}, nil, nil, fmt.Errorf("pkcs8: malformed EncryptedPrivateKeyInfo: %w", errors.Join(err, trailing(rest)))
	}
	if !info.Algorithm.Algorithm.Equal(oidPBES2) {
		return pbkdf2Params{}, nil, nil, fmt.Errorf("pkcs8: encrypted with %v, not PBES2", info.Algorithm.Algorithm)
	}
	var params pbes2Params
	if rest, err := asn1.Unmarshal(info.Algorithm.Parameters.FullBytes, &params); err != nil || len(rest) > 0 {
		return pbkdf2Params{}, nil, nil, fmt.Errorf("pkcs8: malformed PBES2 parameters: %w", errors.Join(err, trailing(rest)))
	}
	if !params.KeyDerivationFunc.Algorithm.Equal(oidPBKDF2) || !params.EncryptionScheme.Algorithm.Equal(oidAES256CBC) {
		return pbkdf2Params{}, nil, nil, fmt.Errorf("pkcs8: PBES2 with %v and %v, not PBKDF2 and AES-256-CBC",
			params.KeyDerivationFunc.Algorithm, params.EncryptionScheme.Algorithm)
	}
	if rest, err := asn1.Unmarshal(params.KeyDerivationFunc.Parameters.FullBytes, &kdf); err != nil || len(rest) > 0 {
		return pbkdf2Params{}, nil, nil, fmt.Errorf("pkcs8: malformed PBKDF2 parameters: %w", errors.Join(err, trailing(rest)))
	}
	if len(kdf.Salt) < 8 {
		return pbkdf2Params{}, nil, nil, fmt.Errorf("pkcs8: PBKDF2 salt of %d bytes is too short (minimum 8)", len(kdf.Salt))
	}
	if !kdf.PRF.Algorithm.Equal(oidHMACSHA256) {
		return pbkdf2Params{}, nil, nil, fmt.Errorf("pkcs8: PBKDF2 with %v, not HMAC-SHA-256", kdf.PRF.Algorithm)
	}
	if kdf.KeyLength != 0 && kdf.KeyLength != 32 {
		return pbkdf2Params{}, nil, nil, fmt.Errorf("pkcs8: a PBKDF2 key of %d bytes, not 32", kdf.KeyLength)
	}
	if rest, err := asn1.Unmarshal(params.EncryptionScheme.Parameters.FullBytes, &iv); err != nil || len(rest) > 0 || len(iv) != aes.BlockSize {
		return pbkdf2Params{}, nil, nil, errors.New("pkcs8: malformed AES-256-CBC IV")
	}
	if len(info.EncryptedData) == 0 || len(info.EncryptedData)%aes.BlockSize != 0 {
		return pbkdf2Params{}, nil, nil, errors.New("pkcs8: the encrypted key is not whole AES blocks")
	}
	const maxIterations = 10_000_000
	if kdf.IterationCount <= 0 || kdf.IterationCount > maxIterations {
		return pbkdf2Params{}, nil, nil, fmt.Errorf("pkcs8: PBKDF2 iteration count %d is out of range (1..%d)", kdf.IterationCount, maxIterations)
	}
	return kdf, iv, info.EncryptedData, nil
}

func trailing(rest []byte) error {
	if len(rest) > 0 {
		return fmt.Errorf("%d bytes after it", len(rest))
	}
	return nil
}

// pad is b padded to a whole number of blocks, PKCS #7.
func pad(b []byte, size int) []byte {
	n := size - len(b)%size
	return append(bytes.Clone(b), bytes.Repeat([]byte{byte(n)}, n)...) //nolint:gosec // n is at most size, a block of 16
}

// unpad is b without its PKCS #7 padding, and whether the padding was well
// formed, checked in constant time.
func unpad(b []byte, size int) ([]byte, bool) {
	if len(b) == 0 || len(b)%size != 0 {
		return nil, false
	}
	padByte := b[len(b)-1]
	n := int(padByte)
	valid := subtle.ConstantTimeLessOrEq(1, n) & subtle.ConstantTimeLessOrEq(n, size)
	start := len(b) - size
	for i := range size {
		inPad := subtle.ConstantTimeLessOrEq(size-i, n)
		match := subtle.ConstantTimeByteEq(b[start+i], padByte)
		valid &= (1 - inPad) | match
	}
	if valid != 1 {
		return nil, false
	}
	return b[:len(b)-n], true
}
