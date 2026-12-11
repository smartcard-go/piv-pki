package cli

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/smartcard-go/clikit/cobrax"
	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/spf13/cobra"

	pki "github.com/smartcard-go/piv-pki"
)

var (
	completeProfiles = cobrax.CompleteStatic(
		"piv\tFederal PIV (FIPS 201-3)",
		"piv-i\tPIV Interoperable (non-federal)",
	)
	completeAlgorithms = cobrax.CompleteStatic(
		"p256\tECC P-256",
		"p384\tECC P-384",
		"rsa2048\tRSA-2048",
		"rsa3072\tRSA-3072",
	)
	completeFacialFormats = cobrax.CompleteStatic(
		"jpeg2000\tJPEG 2000 (recommended, smaller)",
		"jpeg\tJPEG",
	)
	completeMaxObjectSizes = cobrax.CompleteStatic(
		"3052\tYubiKey 5 PIV object limit",
		"12704\tSP 800-73-5 facial image container max",
	)
	completeAdminAlgorithms = cobrax.CompleteStatic(
		"aes128\tAES-128",
		"aes192\tAES-192",
		"aes256\tAES-256",
		"3des\tTriple-DES (legacy)",
	)
	completeListenAddrs = cobrax.CompleteStatic(
		":8080\tAll interfaces port 8080",
		"127.0.0.1:8080\tLocalhost port 8080",
	)
	completeReasons = cobrax.CompleteStatic(
		"unspecified\tUnspecified (RFC 5280)",
		"key-compromise\tPrivate key compromised",
		"ca-compromise\tCA key compromised",
		"affiliation-changed\tCardholder affiliation changed",
		"superseded\tCertificate replaced",
		"cessation-of-operation\tCertificate no longer needed",
		"certificate-hold\tTemporarily suspended",
		"privilege-withdrawn\tPrivileges withdrawn",
	)
	completeCRLDays = cobrax.CompleteStatic(
		"7\t7 days",
		"30\t30 days (default)",
		"90\t90 days",
	)
)

func (a *App) registerCompletions(root *cobra.Command) {
	cobrax.RegisterFlagCompletions(root, map[string]cobrax.CompletionFunc{
		"config":          cobrax.CompleteFileExts("yaml", "yml", "toml", "json"),
		"dir":             cobrax.CompleteDirs(),
		"reader":          cobrax.CompleteReaders(listReaders),
		"profile":         completeProfiles,
		"algorithm":       completeAlgorithms,
		"card-algorithm":  completeAlgorithms,
		"organization":    cobra.NoFileCompletions,
		"country":         cobra.NoFileCompletions,
		"base-url":        cobra.NoFileCompletions,
		"agency-code":     cobra.NoFileCompletions,
		"system-code":     cobra.NoFileCompletions,
		"policy-arc":      cobra.NoFileCompletions,
		"root":            cobra.NoFileCompletions,
		"issuing-ca":      cobra.NoFileCompletions,
		"content-signing": cobra.NoFileCompletions,
		"issuer":          a.completeIssuingCAs,
		"cardholder":      cobrax.CompleteFileExts("json"),
		"resume":          a.completeResumableEnrollments,
		"facial-image":    cobrax.CompleteFileExts("jpg", "jpeg", "png", "jp2", "j2k"),
		"facial-format":   completeFacialFormats,
		"fingerprints":    cobrax.CompleteFileExts(),
		"max-object-size": completeMaxObjectSizes,
		"admin-algorithm": completeAdminAlgorithms,
		"listen":          completeListenAddrs,
		"reason":          completeReasons,
		"serial":          a.completeRevocableSerials,
		"card":            a.completeRevocableCards,
		"ca":              a.completeCAs,
		"days":            completeCRLDays,
	})
}

// completionDir resolves the PKI directory during Cobra __complete invocations,
// where PersistentPreRunE does not run.
func (a *App) completionDir(cmd *cobra.Command) string {
	if cmd != nil {
		if fl := cmd.Flags().Lookup("dir"); fl != nil && fl.Changed {
			return fl.Value.String()
		}
		if fl := cmd.InheritedFlags().Lookup("dir"); fl != nil && fl.Changed {
			return fl.Value.String()
		}
	}
	if env := os.Getenv("PIV_PKI_DIR"); env != "" {
		return env
	}
	cfgFile := a.ConfigFile
	if cmd != nil {
		if fl := cmd.Flags().Lookup("config"); fl != nil && fl.Changed {
			cfgFile = fl.Value.String()
		} else if fl := cmd.InheritedFlags().Lookup("config"); fl != nil && fl.Changed {
			cfgFile = fl.Value.String()
		}
	}
	if cfgFile == "" {
		cfgFile = os.Getenv("PIV_PKI_CONFIG")
	}
	if v, _, err := clikitcfg.Load(nil, clikitcfg.Options{
		AppName:    "piv-pki",
		EnvPrefix:  "PIV_PKI",
		ConfigFile: cfgFile,
		Defaults:   map[string]any{"dir": "."},
	}); err == nil {
		if d := v.GetString("dir"); d != "" {
			return d
		}
	}
	return "."
}

func (a *App) openForCompletion(cmd *cobra.Command) (*pki.PKI, error) {
	return pki.Open(a.completionDir(cmd), nil)
}

func (a *App) completeIssuingCAs(cmd *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	p, err := a.openForCompletion(cmd)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	as, err := p.Authorities()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var out []string
	for _, auth := range as {
		if auth.Role == pki.RoleIssuing {
			out = append(out, auth.Name+"\t"+auth.Certificate.Subject.String())
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *App) completeCAs(cmd *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	p, err := a.openForCompletion(cmd)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	as, err := p.Authorities()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var out []string
	for _, auth := range as {
		if auth.Role == pki.RoleRoot || auth.Role == pki.RoleIssuing {
			out = append(out, auth.Name+"\t"+auth.Role.String())
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *App) completeResumableEnrollments(cmd *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	enrolledDir := filepath.Join(a.completionDir(cmd), "enrolled")
	entries, err := os.ReadDir(enrolledDir)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(enrolledDir, e.Name()))
		if err != nil {
			continue
		}
		var j pki.Journal
		if err := json.Unmarshal(b, &j); err != nil || j.Finished || j.Cardholder == nil {
			continue
		}
		out = append(out, j.Cardholder.CardUUID.String()+"\t"+j.Cardholder.Name)
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *App) completeRevocableSerials(cmd *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	p, err := a.openForCompletion(cmd)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	rs, err := p.Records()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var out []string
	for i := range rs {
		r := &rs[i]
		if r.Revoked != nil || r.Kind == pki.RoleRoot.String() {
			continue
		}
		out = append(out, r.Serial+"\t"+r.Kind+": "+r.Subject)
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func (a *App) completeRevocableCards(cmd *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	p, err := a.openForCompletion(cmd)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	rs, err := p.Records()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	seen := map[string]bool{}
	var out []string
	for i := range rs {
		r := &rs[i]
		if r.Revoked != nil || r.CardUUID == "" || seen[r.CardUUID] {
			continue
		}
		seen[r.CardUUID] = true
		out = append(out, r.CardUUID+"\t"+r.Subject)
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}
