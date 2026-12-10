// Command piv-pki issues the credentials of PIV cards: the certificates for
// a card's keys, and the objects its issuer signs.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/smartcard-go/piv-pki/cmd/piv-pki/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(cli.Execute(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
