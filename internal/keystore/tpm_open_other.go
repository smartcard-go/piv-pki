//go:build !linux && !windows

package keystore

import (
	"errors"

	"github.com/google/go-tpm/tpm2/transport"
)

func openTPM(_ string) (transport.TPMCloser, error) {
	return nil, errors.New("TPM 2.0 device access is only supported on Linux and Windows")
}
