// Command piv-pki issues the credentials of PIV cards: the certificates for
// a card's keys, and the objects its issuer signs.
package main

import (
	"os"

	"github.com/smartcard-go/piv-pki/cmd/piv-pki/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
