package cli

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"

	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/gen/go/pivpki/v1/pivpkiv1connect"
)

func (a *App) certCmd() *cobra.Command {
	c := &cobra.Command{Use: "cert", Short: "issue PKCS#12 bundles and lint certificates on piv-pki-server"}
	c.AddCommand(a.certP12Cmd(), a.certLintCmd())
	return c
}

func (a *App) certP12Cmd() *cobra.Command {
	var cn, email, kind, passphrase, outPath string
	var dnsNames []string
	var days int32
	cmd := &cobra.Command{
		Use:   "p12",
		Short: "issue a modern AES-256-CBC/SHA-256 PKCS#12 (.p12) bundle for non-PIV devices",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(cn) == "" {
				return clierr.Usage("--cn is required")
			}
			if len(passphrase) < 8 {
				return clierr.Usage("--passphrase must be at least 8 characters")
			}
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			resp, err := pivpkiv1connect.NewCertificateServiceClient(cc).IssuePKCS12(cmd.Context(), &v1.IssuePKCS12Request{
				CommonName:   cn,
				Email:        email,
				DnsNames:     dnsNames,
				Kind:         kind,
				ValidityDays: days,
				Passphrase:   passphrase,
			})
			if err != nil {
				return err
			}
			dest := outPath
			if dest == "" {
				dest = resp.GetFilename()
			}
			if err := os.WriteFile(dest, resp.GetP12Der(), 0o600); err != nil {
				return fmt.Errorf("write %s: %w", dest, err)
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Row("File", dest)
			s.Row("Serial", resp.GetCertificate().GetSerial())
			s.Row("Kind", resp.GetCertificate().GetKind())
			s.Row("Expires", resp.GetCertificate().GetNotAfter())
			return s.Flush()
		},
	}
	cmd.Flags().StringVar(&cn, "cn", "", "certificate Common Name (required)")
	cmd.Flags().StringVar(&email, "email", "", "optional email SAN")
	cmd.Flags().StringSliceVar(&dnsNames, "dns", nil, "optional DNS SANs (repeatable)")
	cmd.Flags().StringVar(&kind, "kind", "tls-client", "template: tls-client, tls-server, smime, code-signing, vpn-client, k8s-node")
	cmd.Flags().Int32Var(&days, "days", 365, "certificate validity in days")
	cmd.Flags().StringVar(&passphrase, "passphrase", "", "PKCS#12 export passphrase (min 8 chars)")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "output .p12 file path (default: server-suggested filename)")
	return cmd
}

func (a *App) certLintCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "lint <serial>",
		Short: "run zlint/v3 RFC 5280 compliance checks on a certificate",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			resp, err := pivpkiv1connect.NewCertificateServiceClient(cc).LintCertificate(cmd.Context(), &v1.SerialRequest{
				Serial: args[0],
			})
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Serial: %s  Errors: %d  Warnings: %d\n",
				resp.GetSerial(), resp.GetErrorCount(), resp.GetWarnCount())
			if len(resp.GetFindings()) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No errors or warnings.")
				return nil
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Header("Status", "Lint", "Detail")
			for _, f := range resp.GetFindings() {
				s.Row(f.GetStatus(), f.GetName(), f.GetDetail())
			}
			return s.Flush()
		},
	}
}

func (a *App) cardMgmtKeyCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "mgmt-key",
		Short: "escrow or recover per-card randomized PIV management keys",
	}

	var keyHex string
	var randomKey bool
	setCmd := &cobra.Command{
		Use:   "set <card-uuid>",
		Short: "store (or generate with --random) an encrypted PIV management key for a card",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if randomKey {
				buf := make([]byte, 32)
				if _, err := rand.Read(buf); err != nil {
					return err
				}
				keyHex = strings.ToUpper(hex.EncodeToString(buf))
			}
			if strings.TrimSpace(keyHex) == "" {
				return clierr.Usage("pass --key <hex> or --random")
			}
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			if _, err := pivpkiv1connect.NewCardServiceClient(cc).SetCardManagementKey(cmd.Context(), &v1.SetCardManagementKeyRequest{
				CardUuid: args[0],
				KeyHex:   keyHex,
			}); err != nil {
				return err
			}
			if randomKey {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Generated and escrowed AES-256 management key for %s: %s\n", args[0], keyHex)
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Escrowed management key for %s.\n", args[0])
			}
			return nil
		},
	}
	setCmd.Flags().StringVar(&keyHex, "key", "", "hex-encoded 16, 24, or 32 byte PIV management key")
	setCmd.Flags().BoolVar(&randomKey, "random", false, "generate a random 32-byte AES-256 management key")

	getCmd := &cobra.Command{
		Use:   "get <card-uuid>",
		Short: "retrieve the escrowed PIV management key for a card (audited)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			resp, err := pivpkiv1connect.NewCardServiceClient(cc).GetCardManagementKey(cmd.Context(), &v1.CardUUIDRequest{
				CardUuid: args[0],
			})
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), resp.GetKeyHex())
			return nil
		},
	}

	c.AddCommand(setCmd, getCmd)
	return c
}
