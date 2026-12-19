package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	pki "github.com/smartcard-go/piv-pki"
	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/gen/go/pivpki/v1/pivpkiv1connect"
)

func (a *App) sshCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ssh",
		Short: "manage OpenSSH user and host certificates on piv-pki-server",
	}
	cmd.AddCommand(
		a.sshInitCmd(),
		a.sshCACmd(),
		a.sshSignCmd(),
		a.sshListCmd(),
		a.sshRevokeCmd(),
	)
	return cmd
}

func (a *App) sshInitCmd() *cobra.Command {
	var role, alg string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "initialize a user or host SSH CA on --server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			cli := pivpkiv1connect.NewSSHServiceClient(cc)
			res, err := cli.InitSSHCA(cmd.Context(), &v1.InitSSHCARequest{
				Role:      role,
				Algorithm: alg,
			})
			if err != nil {
				return err
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Row("SSH CA", res.GetName())
			s.Row("Algorithm", res.GetAlgorithm())
			s.Row("Public key", res.GetPublicKey())
			return s.Flush()
		},
	}
	cmd.Flags().StringVar(&role, "role", "user", "SSH CA role: user or host")
	cmd.Flags().StringVar(&alg, "alg", "ed25519", "key algorithm: ed25519, p384, or mldsa44-ed25519")
	return cmd
}

func (a *App) sshCACmd() *cobra.Command {
	var role string
	var knownHosts bool
	cmd := &cobra.Command{
		Use:   "ca",
		Short: "print SSH CA public key(s) for TrustedUserCAKeys or known_hosts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			cli := pivpkiv1connect.NewSSHServiceClient(cc)
			res, err := cli.ListSSHAuthorities(cmd.Context(), &v1.Empty{})
			if err != nil {
				return err
			}
			for _, auth := range res.GetAuthorities() {
				if role != "" && auth.GetRole() != role {
					continue
				}
				if knownHosts && auth.GetRole() == "host" {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "@cert-authority * %s\n", auth.GetPublicKey())
				} else {
					_, _ = fmt.Fprintln(cmd.OutOrStdout(), auth.GetPublicKey())
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&role, "role", "", "filter by role: user or host")
	cmd.Flags().BoolVar(&knownHosts, "known-hosts", false, "format host CA as @cert-authority * <key>")
	return cmd
}

func (a *App) sshSignCmd() *cobra.Command {
	var certType, pubSrc, keyID, outPath string
	var principals []string
	var ttl time.Duration
	cmd := &cobra.Command{
		Use:   "sign",
		Short: "sign an OpenSSH user or host public key (from file or piv:9A)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if pubSrc == "" {
				return clierr.Usage("--pub is required (path to .pub file or piv:9A)")
			}
			if len(principals) == 0 {
				return clierr.Usage("--principals is required")
			}
			pubKeyStr, err := a.loadSSHPublicKey(cmd, pubSrc)
			if err != nil {
				return err
			}
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			cli := pivpkiv1connect.NewSSHServiceClient(cc)
			res, err := cli.SignSSHKey(cmd.Context(), &v1.SignSSHKeyRequest{
				CertType:   certType,
				PublicKey:  pubKeyStr,
				KeyId:      keyID,
				Principals: principals,
				TtlSeconds: int64(ttl.Seconds()),
			})
			if err != nil {
				return err
			}
			line := res.GetCertAuthorized() + "\n"
			if outPath != "" {
				if err := os.WriteFile(outPath, []byte(line), 0o600); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "wrote SSH %s certificate (serial %d) to %s\n", res.GetCertType(), res.GetSerial(), outPath)
				return nil
			}
			_, _ = fmt.Fprint(cmd.OutOrStdout(), line)
			return nil
		},
	}
	cmd.Flags().StringVar(&certType, "type", "user", "certificate type: user or host")
	cmd.Flags().StringVar(&pubSrc, "pub", "", "path to OpenSSH .pub file, or piv:9A to read from inserted PIV card")
	cmd.Flags().StringSliceVar(&principals, "principals", nil, "comma-separated SSH principals (usernames or hostnames)")
	cmd.Flags().StringVar(&keyID, "key-id", "", "optional certificate key_id")
	cmd.Flags().DurationVar(&ttl, "ttl", 12*time.Hour, "certificate validity duration (e.g. 12h, 720h)")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "write signed *-cert.pub to file instead of stdout")
	return cmd
}

func (a *App) loadSSHPublicKey(cmd *cobra.Command, src string) (string, error) {
	if slotStr, ok := strings.CutPrefix(strings.ToLower(src), "piv:"); ok {
		slot, err := pki.ParseSlot(slotStr)
		if err != nil {
			return "", err
		}
		var out string
		if err := a.withCard(cmd.Context(), func(_ pcsc.Reader, card *piv.Card) error {
			cert, err := card.Certificate(cmd.Context(), slot)
			if err != nil {
				return fmt.Errorf("read PIV slot %s certificate: %w", slotStr, err)
			}
			sshPub, err := ssh.NewPublicKey(cert.PublicKey)
			if err != nil {
				return fmt.Errorf("convert PIV public key to SSH format: %w", err)
			}
			out = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
			return nil
		}); err != nil {
			return "", err
		}
		return out, nil
	}
	b, err := os.ReadFile(src)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func (a *App) sshListCmd() *cobra.Command {
	var includeRevoked bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "list issued SSH certificates",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			cli := pivpkiv1connect.NewSSHServiceClient(cc)
			res, err := cli.ListSSHCertificates(cmd.Context(), &v1.ListSSHCertificatesRequest{
				IncludeRevoked: includeRevoked,
			})
			if err != nil {
				return err
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Header("SERIAL", "TYPE", "KEY ID", "PRINCIPALS", "EXPIRES", "STATUS")
			for _, c := range res.GetCertificates() {
				status := "active"
				if c.GetRevokedAt() != "" {
					status = "revoked"
				}
				s.Row(
					strconv.FormatInt(c.GetSerial(), 10),
					c.GetCertType(),
					c.GetKeyId(),
					strings.Join(c.GetPrincipals(), ","),
					c.GetValidBefore(),
					status,
				)
			}
			return s.Flush()
		},
	}
	cmd.Flags().BoolVar(&includeRevoked, "all", false, "include revoked SSH certificates")
	return cmd
}

func (a *App) sshRevokeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "revoke <serial>",
		Short: "revoke an issued SSH certificate by serial number",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			serial, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil || serial <= 0 {
				return clierr.Usage("invalid SSH certificate serial %q", args[0])
			}
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			cli := pivpkiv1connect.NewSSHServiceClient(cc)
			res, err := cli.RevokeSSHCertificate(cmd.Context(), &v1.RevokeSSHCertificateRequest{Serial: serial})
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "revoked SSH certificate %d (%s)\n", res.GetSerial(), res.GetKeyId())
			return nil
		},
	}
}

func (a *App) trustCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "trust",
		Short: "install or print the PKI Root CA trust anchor",
	}
	var caName, anchorDir string
	var toStdout bool
	installCmd := &cobra.Command{
		Use:   "install",
		Short: "fetch the Root CA PEM from --server and install it into the system trust store (Fedora/RHEL)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			pkiCli := pivpkiv1connect.NewPKIServiceClient(cc)
			bundle, err := pkiCli.ExportBundle(cmd.Context(), &v1.ExportBundleRequest{
				CaName: caName,
				Format: "pem",
			})
			if err != nil {
				return err
			}
			if toStdout {
				_, _ = cmd.OutOrStdout().Write(bundle.GetData())
				return nil
			}
			dest := filepath.Join(anchorDir, "piv-pki-"+caName+".crt")
			if err := os.WriteFile(dest, bundle.GetData(), 0o644); err != nil { //nolint:gosec // system trust anchor is world-readable
				return fmt.Errorf("write trust anchor %s (run with sudo?): %w", dest, err)
			}
			if bin, err := exec.LookPath("update-ca-trust"); err == nil {
				out, runErr := exec.CommandContext(cmd.Context(), bin, "extract").CombinedOutput() //nolint:gosec // invokes system update-ca-trust binary from PATH
				if runErr != nil {
					return fmt.Errorf("update-ca-trust extract: %w: %s", runErr, string(out))
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "installed %s and updated system trust store\n", dest)
				return nil
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "wrote %s (run update-ca-trust extract to activate)\n", dest)
			return nil
		},
	}
	installCmd.Flags().StringVar(&caName, "ca", "root", "CA name to install")
	installCmd.Flags().StringVar(&anchorDir, "anchor-dir", "/etc/pki/ca-trust/source/anchors", "system trust anchor directory")
	installCmd.Flags().BoolVar(&toStdout, "stdout", false, "print PEM to stdout instead of writing to disk")
	cmd.AddCommand(installCmd)
	return cmd
}
