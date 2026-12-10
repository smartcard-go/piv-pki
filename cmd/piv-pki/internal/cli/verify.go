package cli

import (
	"errors"
	"fmt"
	"text/tabwriter"

	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/spf13/cobra"

	pki "github.com/smartcard-go/piv-pki"
)

func (a *App) verifyCmd() *cobra.Command {
	var (
		readerName string
		noPIN      bool
	)
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "check a card against the PKI: its signatures, certificates, keys and objects",
		Long: "Each certificate is checked for its chain to the PKI's root, that the PKI issued it to this card " +
			"and has not revoked it, its slot's profile, and its expiry against the card's; the CHUID's signature; and " +
			"that the card holds the card authentication key. With the PIN, PIV_PIN or asked for, also the PIV " +
			"authentication key, the Security Object, and the biometrics' signatures. Only reads the card.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			p, cleanupPass, err := a.open()
			if err != nil {
				return err
			}
			defer cleanupPass()
			reader, err := pickReader(ctx, readerName)
			if err != nil {
				return err
			}
			var pin func(piv.Reference) ([]byte, error)
			if !noPIN {
				var cleanupPIN func()
				pin, cleanupPIN = a.pinSource()
				defer cleanupPIN()
			}
			conn, err := reader.Connect(ctx, pcsc.WithEndDisposition(pcsc.Reset), pcsc.WithCloseDisposition(pcsc.Reset)) // the PIN verified ends with the check
			if err != nil {
				return fmt.Errorf("%s: %w", reader, err)
			}
			ran := false
			v, err := piv.Do(ctx, conn, func(card *piv.Card) (*pki.Verification, error) {
				ran = true
				return p.Verify(ctx, card, pin)
			})
			if err != nil && !ran {
				err = fmt.Errorf("%s: no PIV card: %w", reader, err)
			}
			if err := errors.Join(err, conn.Close()); err != nil {
				return err
			}
			if a.jsonOut {
				if err := writeJSON(a.Out, v); err != nil {
					return err
				}
			} else {
				_, _ = fmt.Fprintf(a.Out, "Card %s in %s:\n", v.CardUUID, reader)
				tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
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
		},
	}
	cmd.Flags().StringVar(&readerName, "reader", "", "the reader whose name holds this; the only one with a card by default")
	cmd.Flags().BoolVar(&noPIN, "no-pin", false, "skip what the PIN guards")
	return cmd
}
