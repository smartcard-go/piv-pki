package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"strings"

	"github.com/smartcard-go/piv"
)

// check is a's PIV algorithm, for a key generated on a card, or why it is
// none.
func (a Algorithm) check() (piv.Algorithm, error) {
	switch a {
	case ECCP256:
		return piv.ECCP256, nil
	case ECCP384:
		return piv.ECCP384, nil
	case RSA2048:
		return piv.RSA2048, nil
	case RSA3072:
		return piv.RSA3072, nil
	}
	return 0, fmt.Errorf("algorithm %v: not %s", a, strings.Join(AlgorithmStrings(), ", "))
}

// PIV is a's PIV algorithm, for a key generated on a card.
func (a Algorithm) PIV() (piv.Algorithm, error) { return a.check() }

// generate is a new key of a, in memory.
func (a Algorithm) generate() (crypto.Signer, error) {
	switch a {
	case ECCP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case ECCP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case RSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case RSA3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	}
	_, err := a.check()
	return nil, err
}

// samePublic reports whether key is the private key of cert.
func samePublic(key crypto.Signer, cert *x509.Certificate) bool {
	pub, ok := key.Public().(interface {
		Equal(other crypto.PublicKey) bool
	})
	return ok && pub.Equal(cert.PublicKey)
}
