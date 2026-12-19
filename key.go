package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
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
	case MLDSA65, MLDSA87:
		return 0, fmt.Errorf("algorithm %v: not a PIV card algorithm (p256, p384, rsa2048, rsa3072)", a)
	}
	return 0, fmt.Errorf("algorithm %v: not a PIV card algorithm (p256, p384, rsa2048, rsa3072)", a)
}

// checkCA reports whether a is valid for CA and software certificates
// (SP 800-78-5 classical algorithms plus FIPS 204 ML-DSA-65 and ML-DSA-87).
func (a Algorithm) checkCA() error {
	switch a {
	case ECCP256, ECCP384, RSA2048, RSA3072, MLDSA65, MLDSA87:
		return nil
	}
	return fmt.Errorf("algorithm %v: not %s", a, strings.Join(AlgorithmStrings(), ", "))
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
	case MLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case MLDSA87:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return nil, a.checkCA()
}

// samePublic reports whether key is the private key of cert.
func samePublic(key crypto.Signer, cert *x509.Certificate) bool {
	pub, ok := key.Public().(interface {
		Equal(other crypto.PublicKey) bool
	})
	return ok && pub.Equal(cert.PublicKey)
}
