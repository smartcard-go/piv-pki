package keystore

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const tpmBlobVersion = 1

// MaxTPMSecretLen is the maximum secret length accepted by TPM2_Create
// (MAX_SYM_DATA in the TPM 2.0 specification).
const MaxTPMSecretLen = 128

// TPMSealedBlob is the on-disk JSON representation of a passphrase sealed to
// the host's TPM 2.0 Storage Root Key (ECC P-256 SRK).
type TPMSealedBlob struct {
	Version int    `json:"version"`
	Public  []byte `json:"public"`
	Private []byte `json:"private"`
}

// SealToTPM seals secret to the local TPM 2.0 device's ECC Storage Root Key
// (SRK) and returns a JSON-encoded blob that can only be unsealed by the same
// TPM. If devicePath is empty, the platform default (e.g. /dev/tpmrm0) is used.
func SealToTPM(devicePath string, secret []byte) ([]byte, error) {
	tpm, err := openTPM(devicePath)
	if err != nil {
		return nil, fmt.Errorf("open TPM: %w", err)
	}
	defer func() { _ = tpm.Close() }()
	return SealToTPMTransport(tpm, secret)
}

// UnsealFromTPM unseals a blob produced by SealToTPM using the local TPM 2.0
// device. The caller should clear the returned byte slice after use.
func UnsealFromTPM(devicePath string, blob []byte) ([]byte, error) {
	tpm, err := openTPM(devicePath)
	if err != nil {
		return nil, fmt.Errorf("open TPM: %w", err)
	}
	defer func() { _ = tpm.Close() }()
	return UnsealFromTPMTransport(tpm, blob)
}

// SealToTPMTransport seals secret using an already-open TPM 2.0 transport.
func SealToTPMTransport(tpm transport.TPM, secret []byte) ([]byte, error) {
	if len(secret) == 0 {
		return nil, errors.New("tpm seal: secret must not be empty")
	}
	if len(secret) > MaxTPMSecretLen {
		return nil, fmt.Errorf("tpm seal: secret exceeds maximum length of %d bytes", MaxTPMSecretLen)
	}

	srk, err := createECCSRK(tpm)
	if err != nil {
		return nil, err
	}
	defer flushHandle(tpm, srk.ObjectHandle)

	createResp, err := tpm2.Create{
		ParentHandle: tpm2.NamedHandle{
			Handle: srk.ObjectHandle,
			Name:   srk.Name,
		},
		InSensitive: tpm2.TPM2BSensitiveCreate{
			Sensitive: &tpm2.TPMSSensitiveCreate{
				Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{
					Buffer: secret,
				}),
			},
		},
		InPublic: tpm2.New2B(tpm2.TPMTPublic{
			Type:    tpm2.TPMAlgKeyedHash,
			NameAlg: tpm2.TPMAlgSHA256,
			ObjectAttributes: tpm2.TPMAObject{
				FixedTPM:     true,
				FixedParent:  true,
				UserWithAuth: true,
				NoDA:         true,
			},
		}),
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("tpm create sealed object: %w", err)
	}

	out := TPMSealedBlob{
		Version: tpmBlobVersion,
		Public:  tpm2.Marshal(createResp.OutPublic),
		Private: tpm2.Marshal(createResp.OutPrivate),
	}
	return json.MarshalIndent(out, "", "  ")
}

// UnsealFromTPMTransport unseals a TPMSealedBlob using an already-open TPM 2.0
// transport.
func UnsealFromTPMTransport(tpm transport.TPM, blob []byte) ([]byte, error) {
	var parsed TPMSealedBlob
	if err := json.Unmarshal(blob, &parsed); err != nil {
		return nil, fmt.Errorf("parse TPM sealed blob: %w", err)
	}
	if parsed.Version != tpmBlobVersion {
		return nil, fmt.Errorf("unsupported TPM sealed blob version %d", parsed.Version)
	}
	if len(parsed.Public) == 0 || len(parsed.Private) == 0 {
		return nil, errors.New("parse TPM sealed blob: missing public or private key material")
	}
	pub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](parsed.Public)
	if err != nil {
		return nil, fmt.Errorf("unmarshal TPM public blob: %w", err)
	}
	priv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](parsed.Private)
	if err != nil {
		return nil, fmt.Errorf("unmarshal TPM private blob: %w", err)
	}
	if tpm == nil {
		return nil, errors.New("tpm transport is nil")
	}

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
		InPrivate: *priv,
		InPublic:  *pub,
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("tpm load sealed object: %w", err)
	}
	defer flushHandle(tpm, loadResp.ObjectHandle)

	unsealResp, err := tpm2.Unseal{
		ItemHandle: tpm2.NamedHandle{
			Handle: loadResp.ObjectHandle,
			Name:   loadResp.Name,
		},
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("tpm unseal: %w", err)
	}
	return unsealResp.OutData.Buffer, nil
}

func createECCSRK(tpm transport.TPM) (*tpm2.CreatePrimaryResponse, error) {
	resp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("tpm create primary SRK: %w", err)
	}
	return resp, nil
}

func flushHandle(tpm transport.TPM, h tpm2.TPMHandle) {
	_, _ = tpm2.FlushContext{FlushHandle: h}.Execute(tpm)
}
