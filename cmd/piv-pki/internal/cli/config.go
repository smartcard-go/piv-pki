package cli

import (
	"os"
	"slices"
	"strconv"

	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"
)

var pivPKIForbiddenSecretKeys = slices.Concat(
	clikitcfg.DefaultForbiddenSecretKeys,
	[]string{
		"passphrase",
		"piv_pki_passphrase",
		"piv-pki-passphrase",
		"piv-pin",
		"piv-puk",
		"piv-admin-key",
	},
)

func (a *App) loadConfig(cmd *cobra.Command) error {
	cfgFile := a.ConfigFile
	if cfgFile == "" && !cmd.Flags().Changed("config") {
		cfgFile = os.Getenv("PIV_PKI_CONFIG")
	}
	v, usedFile, err := clikitcfg.Load(cmd, clikitcfg.Options{
		AppName:       "piv-pki",
		EnvPrefix:     "PIV_PKI",
		ConfigFile:    cfgFile,
		Defaults:      map[string]any{"dir": ".", "listen": ":8080"},
		ForbiddenKeys: pivPKIForbiddenSecretKeys,
	})
	if err != nil {
		return err
	}
	a.ConfigUsed = usedFile
	a.Dir = v.GetString("dir")
	a.Reader = v.GetString("reader")
	if a.Reader == "" && !cmd.Flags().Changed("reader") {
		a.Reader = os.Getenv("PIV_READER")
	}
	a.Listen = v.GetString("listen")
	a.Trace = v.GetBool("trace")
	return nil
}

func (a *App) configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "inspect resolved CLI configuration (flags, environment, and config file)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "show active config file and resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s := sheet.New(cmd.OutOrStdout())
			cfgFile := a.ConfigUsed
			if cfgFile == "" {
				cfgFile = "(none)"
			}
			s.Row("Config file", cfgFile)
			s.Row("Dir", a.Dir)
			if a.Reader != "" {
				s.Row("Reader", a.Reader)
			}
			s.Row("Listen", a.Listen)
			s.Row("Trace", strconv.FormatBool(a.Trace))
			return s.Flush()
		},
	})
	return cmd
}
