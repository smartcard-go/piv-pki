package cli

import (
	"io"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/spf13/cobra"

	pki "github.com/smartcard-go/piv-pki"
)

func (a *App) verifyCmd() *cobra.Command {
	var noPIN bool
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
			var pin func(piv.Reference) ([]byte, error)
			if !noPIN {
				var cleanupPIN func()
				pin, cleanupPIN = a.pinSource()
				defer cleanupPIN()
			}
			var (
				reader pcsc.Reader
				v      *pki.Verification
			)
			err = a.withCard(ctx, func(r pcsc.Reader, card *piv.Card) error {
				reader = r
				var verr error
				v, verr = p.Verify(ctx, card, pin)
				return verr
			})
			if err != nil {
				return err
			}
			err = a.report(v, func(w io.Writer) error {
				s := sheet.New(w)
				s.Section("Card " + v.CardUUID + " in " + string(reader) + ":")
				for _, c := range v.Checks {
					s.Row(c.Status.String(), c.Name, c.Detail)
				}
				return s.Flush()
			})
			if err != nil {
				return err
			}
			if v.Failed() {
				return clierr.Explain("the card fails the PKI's checks", clierr.ErrNotVerified)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&noPIN, "no-pin", false, "skip what the PIN guards")
	return cmd
}
