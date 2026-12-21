//go:build linux

package keystore

import (
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

func openTPM(devicePath string) (transport.TPMCloser, error) {
	if devicePath == "" {
		devicePath = "/dev/tpmrm0"
	}
	return linuxtpm.Open(devicePath)
}
