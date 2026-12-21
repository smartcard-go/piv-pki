package keystore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const tpmKeyBlobVersion = 1

// TPMKeyBlob is the JSON-encoded representation of a non-exportable ECDSA
// signing key created inside a TPM 2.0 chip under its ECC Storage Root Key.
type TPMKeyBlob struct {
	Type    string `json:"type"` // "tpm2-ecdsa-key"
	Version int    `json:"version"`
	Curve   string `json:"curve"` // "P-256" or "P-384"
	Public  []byte `json:"public"`
	Private []byte `json:"private"`
}

// IsTPMKeyBlob reports whether raw looks like a JSON TPMKeyBlob.
func IsTPMKeyBlob(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{' && bytes.Contains(trimmed, []byte(`"tpm2-ecdsa-key"`))
}

// TPMSigner implements crypto.Signer backed by a non-exportable TPM 2.0 ECDSA
// key. The private key never leaves the TPM chip.
type TPMSigner struct {
	devicePath string
	pub        *ecdsa.PublicKey
	pub2B      tpm2.TPM2BPublic
	priv2B     tpm2.TPM2BPrivate
	hashAlg    tpm2.TPMAlgID
	mu         sync.Mutex
}

// GenerateTPMKey creates a new non-exportable ECDSA signing key (P-256 or
// P-384) inside the local TPM 2.0 device and returns a TPMSigner plus its
// serializable TPMKeyBlob JSON.
func GenerateTPMKey(devicePath string, curve elliptic.Curve) (*TPMSigner, []byte, error) {
	tpm, err := openTPM(devicePath)
	if err != nil {
		return nil, nil, fmt.Errorf("open TPM: %w", err)
	}
	defer func() { _ = tpm.Close() }()
	return GenerateTPMKeyTransport(tpm, devicePath, curve)
}

// GenerateTPMKeyTransport creates a TPM 2.0 ECDSA signing key using an open
// transport.TPM.
func GenerateTPMKeyTransport(tpm transport.TPM, devicePath string, curve elliptic.Curve) (*TPMSigner, []byte, error) {
	if tpm == nil {
		return nil, nil, errors.New("tpm transport is nil")
	}
	curveID, hashAlg, curveName, err := tpmCurveParams(curve)
	if err != nil {
		return nil, nil, err
	}

	srk, err := createECCSRK(tpm)
	if err != nil {
		return nil, nil, err
	}
	defer flushHandle(tpm, srk.ObjectHandle)

	createResp, err := tpm2.Create{
		ParentHandle: tpm2.NamedHandle{
			Handle: srk.ObjectHandle,
			Name:   srk.Name,
		},
		InPublic: tpm2.New2B(tpm2.TPMTPublic{
			Type:    tpm2.TPMAlgECC,
			NameAlg: tpm2.TPMAlgSHA256,
			ObjectAttributes: tpm2.TPMAObject{
				FixedTPM:            true,
				FixedParent:         true,
				SensitiveDataOrigin: true,
				UserWithAuth:        true,
				NoDA:                true,
				SignEncrypt:         true,
			},
			Parameters: tpm2.NewTPMUPublicParms(
				tpm2.TPMAlgECC,
				&tpm2.TPMSECCParms{
					CurveID: curveID,
					Scheme: tpm2.TPMTECCScheme{
						Scheme: tpm2.TPMAlgECDSA,
						Details: tpm2.NewTPMUAsymScheme(
							tpm2.TPMAlgECDSA,
							&tpm2.TPMSSigSchemeECDSA{HashAlg: hashAlg},
						),
					},
				},
			),
		}),
	}.Execute(tpm)
	if err != nil {
		return nil, nil, fmt.Errorf("tpm create signing key: %w", err)
	}

	blob := TPMKeyBlob{
		Type:    "tpm2-ecdsa-key",
		Version: tpmKeyBlobVersion,
		Curve:   curveName,
		Public:  tpm2.Marshal(createResp.OutPublic),
		Private: tpm2.Marshal(createResp.OutPrivate),
	}
	blobJSON, err := json.MarshalIndent(blob, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	signer, err := LoadTPMKey(devicePath, blobJSON)
	if err != nil {
		return nil, nil, err
	}
	return signer, blobJSON, nil
}

// LoadTPMKey parses a TPMKeyBlob JSON and returns a crypto.Signer that executes
// ECDSA signatures on the TPM 2.0 device.
func LoadTPMKey(devicePath string, blobJSON []byte) (*TPMSigner, error) {
	var parsed TPMKeyBlob
	if err := json.Unmarshal(blobJSON, &parsed); err != nil {
		return nil, fmt.Errorf("parse TPM key blob: %w", err)
	}
	if parsed.Type != "tpm2-ecdsa-key" || parsed.Version != tpmKeyBlobVersion {
		return nil, fmt.Errorf("unsupported TPM key blob type=%q version=%d", parsed.Type, parsed.Version)
	}
	if len(parsed.Public) == 0 || len(parsed.Private) == 0 {
		return nil, errors.New("parse TPM key blob: missing public or private key material")
	}
	pub2B, err := tpm2.Unmarshal[tpm2.TPM2BPublic](parsed.Public)
	if err != nil {
		return nil, fmt.Errorf("unmarshal TPM key public: %w", err)
	}
	priv2B, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](parsed.Private)
	if err != nil {
		return nil, fmt.Errorf("unmarshal TPM key private: %w", err)
	}
	pubContents, err := pub2B.Contents()
	if err != nil {
		return nil, fmt.Errorf("read TPM public contents: %w", err)
	}
	stdPub, err := tpm2.Pub(*pubContents)
	if err != nil {
		return nil, fmt.Errorf("extract Go public key from TPM blob: %w", err)
	}
	ecPub, ok := stdPub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("TPM key is %T, expected *ecdsa.PublicKey", stdPub)
	}
	_, hashAlg, _, err := tpmCurveParams(ecPub.Curve)
	if err != nil {
		return nil, err
	}
	return &TPMSigner{
		devicePath: devicePath,
		pub:        ecPub,
		pub2B:      *pub2B,
		priv2B:     *priv2B,
		hashAlg:    hashAlg,
	}, nil
}

// Public returns the ECDSA public key corresponding to the TPM-resident key.
func (s *TPMSigner) Public() crypto.PublicKey {
	return s.pub
}

// Sign computes an ASN.1 DER ECDSA signature over digest inside the TPM 2.0.
func (s *TPMSigner) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tpm, err := openTPM(s.devicePath)
	if err != nil {
		return nil, fmt.Errorf("open TPM for signing: %w", err)
	}
	defer func() { _ = tpm.Close() }()

	srk, err := createECCSRK(tpm)
	if err != nil {
		return nil, err
	}
	defer flushHandle(tpm, srk.ObjectHandle)

	loadResp, err := tpm2.Load{
		ParentHandle: tpm2.NamedHandle{
			Handle: srk.ObjectHandle,
			Name:   srk.Name,
		},
		InPrivate: s.priv2B,
		InPublic:  s.pub2B,
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("tpm load signing key: %w", err)
	}
	defer flushHandle(tpm, loadResp.ObjectHandle)

	signResp, err := tpm2.Sign{
		KeyHandle: tpm2.NamedHandle{
			Handle: loadResp.ObjectHandle,
			Name:   loadResp.Name,
		},
		Digest: tpm2.TPM2BDigest{Buffer: digest},
		InScheme: tpm2.TPMTSigScheme{
			Scheme: tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUSigScheme(
				tpm2.TPMAlgECDSA,
				&tpm2.TPMSSchemeHash{HashAlg: s.hashAlg},
			),
		},
		Validation: tpm2.TPMTTKHashCheck{
			Tag:       tpm2.TPMSTHashCheck,
			Hierarchy: tpm2.TPMRHNull,
		},
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("tpm sign: %w", err)
	}
	ecSig, err := signResp.Signature.Signature.ECDSA()
	if err != nil {
		return nil, fmt.Errorf("extract TPM ECDSA signature: %w", err)
	}
	return asn1.Marshal(struct {
		R, S *big.Int
	}{
		R: new(big.Int).SetBytes(ecSig.SignatureR.Buffer),
		S: new(big.Int).SetBytes(ecSig.SignatureS.Buffer),
	})
}

func tpmCurveParams(curve elliptic.Curve) (curveID tpm2.TPMECCCurve, hashAlg tpm2.TPMAlgID, name string, err error) {
	switch curve {
	case elliptic.P256():
		return tpm2.TPMECCNistP256, tpm2.TPMAlgSHA256, "P-256", nil
	case elliptic.P384():
		return tpm2.TPMECCNistP384, tpm2.TPMAlgSHA384, "P-384", nil
	default:
		return 0, 0, "", errors.New("TPM 2.0 ECDSA signing supports P-256 and P-384")
	}
}
