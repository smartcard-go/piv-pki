package cli

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/spf13/cobra"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/gen/go/pivpki/v1/pivpkiv1connect"
)

type recoverOpts struct {
	keyID       string
	outKey      string
	outCert     string
	slotStr     string
	installCert bool
	adminAlgStr string
}

func (a *App) recoverCmd() *cobra.Command {
	var opts recoverOpts
	cmd := &cobra.Command{
		Use:   "recover",
		Short: "recover an escrowed 9D key from piv-pki-server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runRecover(cmd, &opts)
		},
	}
	cmd.Flags().StringVar(&opts.keyID, "key-id", "", "escrowed key ID")
	cmd.Flags().StringVar(&opts.outKey, "out-key", "", "write recovered PKCS#8 private key PEM (mode 0600)")
	cmd.Flags().StringVar(&opts.outCert, "out-cert", "", "write certificate PEM")
	cmd.Flags().StringVar(&opts.slotStr, "slot", "82", "retired slot hex (82..95) when --install-cert is set")
	cmd.Flags().BoolVar(&opts.installCert, "install-cert", false, "write certificate to --slot on the inserted PIV card")
	cmd.Flags().StringVar(&opts.adminAlgStr, "admin-algorithm", "", "admin key algorithm")
	return cmd
}

func (a *App) runRecover(cmd *cobra.Command, opts *recoverOpts) error {
	if opts.keyID == "" {
		return clierr.Usage("--key-id is required")
	}
	cc, err := a.rpcClient(true)
	if err != nil {
		return err
	}
	ec := pivpkiv1connect.NewEnrollmentServiceClient(cc)
	resp, err := ec.RecoverKey(cmd.Context(), &v1.RecoverKeyRequest{
		KeyId:      opts.keyID,
		Passphrase: os.Getenv("PIV_PKI_PASSPHRASE"),
	})
	if err != nil {
		return err
	}
	if opts.outKey != "" {
		p := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: resp.GetPrivateKeyPkcs8Der()})
		err := os.WriteFile(opts.outKey, p, 0o600)
		clear(p)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Wrote private key (PKCS#8) to %s\n", opts.outKey)
	}
	if opts.outCert != "" {
		p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: resp.GetCertDer()})
		if err := os.WriteFile(opts.outCert, p, 0o644); err != nil { //nolint:gosec // public certificate PEM
			return err
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Wrote certificate to %s\n", opts.outCert)
	}
	if opts.installCert {
		return a.installRecoveredCert(cmd, opts.slotStr, opts.adminAlgStr, resp.GetCertDer(), resp.GetCertSerial())
	}
	return nil
}

func (a *App) installRecoveredCert(cmd *cobra.Command, slotStr, adminAlgStr string, certDER []byte, serial string) error {
	v, err := strconv.ParseUint(strings.TrimPrefix(slotStr, "0x"), 16, 8)
	if err != nil {
		return clierr.Usage("invalid --slot %q", slotStr)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return err
	}
	adminHex, err := a.secret("PIV_ADMIN_KEY", "PIV Administration Key (hex): ")
	if err != nil {
		return err
	}
	defer clear(adminHex)
	adminKey, err := hex.DecodeString(strings.TrimSpace(string(adminHex)))
	if err != nil {
		return clierr.Usage("PIV_ADMIN_KEY must be hex")
	}
	defer clear(adminKey)
	var alg piv.Algorithm
	if adminAlgStr != "" {
		alg = administrationAlgorithms[strings.ToLower(adminAlgStr)]
	}
	slot := piv.Slot(byte(v))
	var onCard int
	if err := a.withCard(cmd.Context(), func(_ pcsc.Reader, card *piv.Card) error {
		if err := authenticateAdmin(cmd.Context(), card, adminKey, alg); err != nil {
			return err
		}
		if err := card.PutCertificate(cmd.Context(), slot, cert); err != nil {
			return err
		}
		var err error
		onCard, err = updateKeyHistory(cmd.Context(), card, slot)
		return err
	}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Installed certificate %s into slot %s\n", serial, slotStr)
	if onCard > 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Updated Key History Object (5FC10C): %d on-card retired certificate(s)\n", onCard)
	}
	return nil
}

// updateKeyHistory updates the PIV Key History Object (5FC10C) when a
// certificate is installed in a retired key management slot (0x82..0x95).
func updateKeyHistory(ctx context.Context, card *piv.Card, slot piv.Slot) (int, error) {
	if slot < 0x82 || slot > 0x95 {
		return 0, nil
	}
	kh, err := card.Get[piv.KeyHistory](ctx)
	if err != nil {
		if !errors.Is(err, piv.ErrNotFound) {
			return 0, fmt.Errorf("read Key History Object: %w", err)
		}
		kh = &piv.KeyHistory{}
	}
	needed := int(slot) - 0x82 + 1
	if needed > kh.OnCardCerts {
		kh.OnCardCerts = needed
	}
	if kh.OnCardCerts+kh.OffCardCerts > 20 {
		kh.OffCardCerts = 20 - kh.OnCardCerts
		if kh.OffCardCerts == 0 {
			kh.OffCardCertURL = ""
		}
	}
	raw, err := kh.MarshalBinary()
	if err != nil {
		return 0, fmt.Errorf("encode Key History Object: %w", err)
	}
	if err := card.PutObject(ctx, piv.ObjectKeyHistory, raw); err != nil {
		return 0, fmt.Errorf("write Key History Object: %w", err)
	}
	return kh.OnCardCerts, nil
}
