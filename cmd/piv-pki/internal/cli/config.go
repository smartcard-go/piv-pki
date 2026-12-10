package cli

import (
	"io"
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

// ResolvedConfigJSON is the non-secret configuration summary printed by
// `piv-pki config show`.
type ResolvedConfigJSON struct {
	ConfigFile string `json:"config_file,omitempty"`
	Dir        string `json:"dir"`
	Reader     string `json:"reader,omitempty"`
	Listen     string `json:"listen"`
	JSON       bool   `json:"json"`
	Trace      bool   `json:"trace"`
}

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
	a.JSON = v.GetBool("json")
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
		RunE: func(*cobra.Command, []string) error {
			out := ResolvedConfigJSON{
				ConfigFile: a.ConfigUsed,
				Dir:        a.Dir,
				Reader:     a.Reader,
				Listen:     a.Listen,
				JSON:       a.JSON,
				Trace:      a.Trace,
			}
			return a.report(&out, func(w io.Writer) error {
				s := sheet.New(w)
				cfgFile := out.ConfigFile
				if cfgFile == "" {
					cfgFile = "(none)"
				}
				s.Row("Config file", cfgFile)
				s.Row("Dir", out.Dir)
				if out.Reader != "" {
					s.Row("Reader", out.Reader)
				}
				s.Row("Listen", out.Listen)
				s.Row("JSON", strconv.FormatBool(out.JSON))
				s.Row("Trace", strconv.FormatBool(out.Trace))
				return s.Flush()
			})
		},
	})
	return cmd
}
