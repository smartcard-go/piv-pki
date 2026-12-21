package keystore

import (
	"bytes"
	"crypto"
	"crypto/elliptic"
	"errors"
	"fmt"
	"io"
	"sync"

	keyfile "github.com/foxboron/go-tpm-keyfiles"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const tss2PEMHeader = "-----BEGIN TSS2 PRIVATE KEY-----"

// IsTPMKeyBlob reports whether raw is a standard ASN.1 TSS2 PRIVATE KEY PEM
// file produced by go-tpm-keyfiles / tpm2-openssl.
func IsTPMKeyBlob(raw []byte) bool {
	return bytes.Contains(raw, []byte(tss2PEMHeader))
}

// TPMSigner implements crypto.Signer backed by a non-exportable TPM 2.0 ECDSA
// key encoded in standard TSS2 PRIVATE KEY PEM format (github.com/foxboron/go-tpm-keyfiles).
// The private key never leaves the TPM chip.
type TPMSigner struct {
	devicePath string
	key        *keyfile.TPMKey
	pub        crypto.PublicKey
	mu         sync.Mutex
}

// GenerateTPMKey creates a new non-exportable ECDSA signing key (P-256 or
// P-384) inside the local TPM 2.0 device and returns a TPMSigner plus its
// standard "-----BEGIN TSS2 PRIVATE KEY-----" PEM bytes.
func GenerateTPMKey(devicePath string, curve elliptic.Curve) (*TPMSigner, []byte, error) {
	tpm, err := openTPM(devicePath)
	if err != nil {
		return nil, nil, fmt.Errorf("open TPM: %w", err)
	}
	defer func() { _ = tpm.Close() }()
	return GenerateTPMKeyTransport(tpm, devicePath, curve)
}

// GenerateTPMKeyTransport creates a TPM 2.0 ECDSA signing key using an open
// transport.TPMCloser and encodes it as a standard TSS2 PRIVATE KEY PEM.
func GenerateTPMKeyTransport(tpm transport.TPMCloser, devicePath string, curve elliptic.Curve) (*TPMSigner, []byte, error) {
	if tpm == nil {
		return nil, nil, errors.New("tpm transport is nil")
	}
	bits, err := tpmCurveBits(curve)
	if err != nil {
		return nil, nil, err
	}
	k, err := keyfile.NewLoadableKey(tpm, tpm2.TPMAlgECC, bits, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("tpm create TSS2 key: %w", err)
	}
	pemBytes := k.Bytes()
	signer, err := LoadTPMKey(devicePath, pemBytes)
	if err != nil {
		return nil, nil, err
	}
	return signer, pemBytes, nil
}

// LoadTPMKey parses a standard TSS2 PRIVATE KEY PEM and returns a crypto.Signer
// that executes signatures on the TPM 2.0 device.
func LoadTPMKey(devicePath string, pemBytes []byte) (*TPMSigner, error) {
	k, err := keyfile.Decode(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("decode TSS2 PRIVATE KEY: %w", err)
	}
	pub, err := k.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("extract TPM public key: %w", err)
	}
	return &TPMSigner{
		devicePath: devicePath,
		key:        k,
		pub:        pub,
	}, nil
}

// Public returns the public key corresponding to the TPM-resident key.
func (s *TPMSigner) Public() crypto.PublicKey {
	return s.pub
}

// Sign computes a signature over digest inside the TPM 2.0 chip.
func (s *TPMSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tpm, err := openTPM(s.devicePath)
	if err != nil {
		return nil, fmt.Errorf("open TPM for signing: %w", err)
	}
	defer func() { _ = tpm.Close() }()

	signer, err := s.key.Signer(tpm, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("load TSS2 signer: %w", err)
	}
	return signer.Sign(rand, digest, opts)
}

func tpmCurveBits(curve elliptic.Curve) (int, error) {
	switch curve {
	case elliptic.P256():
		return 256, nil
	case elliptic.P384():
		return 384, nil
	default:
		return 0, errors.New("TPM 2.0 ECDSA signing supports P-256 and P-384")
	}
}
