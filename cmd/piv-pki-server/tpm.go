package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/smartcard-go/piv-pki/internal/keystore"
)

func (c *serverConfig) tpmCmd() *cobra.Command {
	tpmCmd := &cobra.Command{
		Use:   "tpm",
		Short: "TPM 2.0 passphrase sealing utilities",
	}
	var outPath string
	sealCmd := &cobra.Command{
		Use:   "seal",
		Short: "seal the CA passphrase to the local TPM 2.0 device for unattended unlock",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(outPath) == "" {
				return errors.New("--out path is required")
			}
			secret, err := readPassphraseForSeal(cmd, c.passphraseFile)
			if err != nil {
				return err
			}
			defer clear(secret)
			blob, err := keystore.SealToTPM(c.tpmDevice, secret)
			if err != nil {
				return err
			}
			if err := os.WriteFile(outPath, blob, 0o600); err != nil {
				return fmt.Errorf("write sealed blob: %w", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Sealed passphrase to TPM 2.0 blob: %s\n", outPath)
			return nil
		},
	}
	sealCmd.Flags().StringVar(&outPath, "out", "", "output file path for the TPM-sealed passphrase blob (written 0600)")
	tpmCmd.AddCommand(sealCmd)
	return tpmCmd
}

func readPassphraseForSeal(cmd *cobra.Command, passphraseFile string) ([]byte, error) {
	if env := os.Getenv("PIV_PKI_PASSPHRASE"); env != "" {
		return []byte(env), nil
	}
	if passphraseFile != "" {
		b, err := os.ReadFile(passphraseFile) //nolint:gosec // user-configured passphrase file path
		if err != nil {
			return nil, fmt.Errorf("read passphrase file: %w", err)
		}
		trimmed := strings.TrimRight(string(b), "\r\n")
		clear(b)
		if trimmed == "" {
			return nil, errors.New("passphrase file is empty")
		}
		return []byte(trimmed), nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("no interactive terminal; set PIV_PKI_PASSPHRASE or --passphrase-file")
	}
	_, _ = fmt.Fprint(cmd.ErrOrStderr(), "CA passphrase to seal: ")
	pass, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(cmd.ErrOrStderr())
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	if len(pass) == 0 {
		return nil, errors.New("passphrase must not be empty")
	}
	return pass, nil
}
