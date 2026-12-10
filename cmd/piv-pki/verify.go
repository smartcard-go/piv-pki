package main

import (
	"context"
	"errors"
	"fmt"
	"text/tabwriter"

	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/urfave/cli/v3"

	pki "github.com/smartcard-go/piv-pki"
)

func verifyCommand() *cli.Command {
	return &cli.Command{
		Name:  "verify",
		Usage: "check a card against the PKI: its signatures, certificates, keys and objects",
		Description: "Each certificate is checked for its chain to the PKI's root, that the PKI issued it to this card " +
			"and has not revoked it, its slot's profile, and its expiry against the card's; the CHUID's signature; and " +
			"that the card holds the card authentication key. With the PIN, PIV_PIN or asked for, also the PIV " +
			"authentication key, the Security Object, and the biometrics' signatures. Only reads the card.",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "reader", Usage: "the reader whose `NAME` holds this; the only one with a card by default"},
			&cli.BoolFlag{Name: "no-pin", Usage: "skip what the PIN guards"},
		},
		Action: verify,
	}
}

func verify(ctx context.Context, cmd *cli.Command) error {
	p, cleanupPass, err := open(cmd)
	if err != nil {
		return err
	}
	defer cleanupPass()
	reader, err := pickReader(cmd.String("reader"))
	if err != nil {
		return err
	}
	var pin func(piv.Reference) ([]byte, error)
	if !cmd.Bool("no-pin") {
		var cleanupPIN func()
		pin, cleanupPIN = pinSource(cmd)
		defer cleanupPIN()
	}
	conn, err := reader.Connect(ctx, pcsc.WithCloseDisposition(pcsc.Reset)) // the PIN verified ends with the check
	if err != nil {
		return fmt.Errorf("%s: %w", reader, err)
	}
	var v *pki.Verification
	_, err = conn.Do(ctx, func(tx *pcsc.Tx) (struct{}, error) {
		card, err := piv.Select(ctx, tx)
		if err != nil {
			return struct{}{}, fmt.Errorf("%s: no PIV card: %w", reader, err)
		}
		v, err = p.Verify(ctx, card, pin)
		return struct{}{}, err
	})
	if err := errors.Join(err, conn.Close()); err != nil {
		return err
	}
	w := cmd.Root().Writer
	if cmd.Root().Bool("json") {
		if err := writeJSON(w, v); err != nil {
			return err
		}
	} else {
		_, _ = fmt.Fprintf(w, "Card %s in %s:\n", v.CardUUID, reader)
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, c := range v.Checks {
			_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\n", c.Status, c.Name, c.Detail)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if v.Failed() {
		return errors.New("the card fails the PKI's checks")
	}
	return nil
}
