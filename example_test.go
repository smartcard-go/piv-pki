package pki_test

import (
	"fmt"
	"os"
	"time"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
)

func ExampleInit() {
	orig := pkcs8.Iterations
	pkcs8.Iterations = 1000
	defer func() { pkcs8.Iterations = orig }()

	dir, err := os.MkdirTemp("", "piv-pki-example-*")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	cfg := pki.DefaultConfig(pki.ProfilePIVI, "Example Corp")
	names := pki.DefaultNames(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	p, err := pki.Init(dir, &cfg, names, func(string) ([]byte, error) {
		return []byte("example-passphrase"), nil
	})
	if err != nil {
		panic(err)
	}
	as, err := p.Authorities()
	if err != nil {
		panic(err)
	}
	fmt.Printf("profile=%s authorities=%d\n", p.Config().Profile, len(as))
	// Output:
	// profile=piv-i authorities=4
}
