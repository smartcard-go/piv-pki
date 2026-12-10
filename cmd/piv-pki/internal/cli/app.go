// Package cli implements the piv-pki command-line interface on Cobra with
// explicit I/O streams and clean secret zeroing.
package cli

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/spf13/cobra"

	pki "github.com/smartcard-go/piv-pki"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
)

// App holds I/O streams, prompt hooks, and global flags for one CLI invocation.
type App struct {
	Out      io.Writer
	Err      io.Writer
	Prompter termio.Prompter

	ConfigFile string
	ConfigUsed string
	Dir        string
	Reader     string
	Listen     string
	JSON       bool
	Trace      bool
}

// Execute runs the piv-pki CLI and returns the process exit code.
func Execute(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	app := &App{Out: stdout, Err: stderr}
	err := app.Execute(ctx, args)
	if err == nil {
		return clierr.ExitOK
	}
	code := clierr.ExitCode(err, pivPKIClassifier)
	if code != clierr.ExitInterrupted && clierr.Reason(err) != "" {
		_, _ = fmt.Fprintln(stderr, "piv-pki:", clierr.Reason(err))
	}
	return code
}

// Execute builds a fresh Cobra command tree for a and runs args.
func (a *App) Execute(ctx context.Context, args []string) error {
	err := cobrax.Execute(ctx, a.NewRootCmd(), args, a.Err)
	if err != nil && clierr.ExitCode(err, pivPKIClassifier) == clierr.ExitError {
		msg := err.Error()
		if strings.HasPrefix(msg, "at least one of the flags in the group ") ||
			strings.HasPrefix(msg, "if any flags in the group ") {
			return clierr.Usage("%s", msg)
		}
	}
	return err
}

func pivPKIClassifier(err error) (int, bool) {
	switch {
	case errors.Is(err, pcsc.ErrNoReadersAvailable), errors.Is(err, pcsc.ErrNoSmartcard):
		return clierr.ExitNoCard, true
	case errors.Is(err, piv.ErrVerificationFailed), errors.Is(err, piv.ErrBlocked),
		errors.Is(err, piv.ErrSecurityNotSatisfied), errors.Is(err, pkcs8.ErrPassphrase):
		return clierr.ExitAuth, true
	case errors.Is(err, piv.ErrSignature), errors.Is(err, piv.ErrCardNotAuthenticated):
		return clierr.ExitNotVerified, true
	case errors.Is(err, pki.ErrRevoked):
		return clierr.ExitRevoked, true
	}
	return 0, false
}

// NewRootCmd constructs the root Cobra command and its subcommands.
func (a *App) NewRootCmd() *cobra.Command {
	a.Out = cmp.Or(a.Out, io.Discard)
	a.Err = cmp.Or(a.Err, io.Discard)
	a.ConfigFile = ""
	a.ConfigUsed = ""
	a.Dir = "."
	a.Reader = ""
	a.Listen = ":8080"
	a.JSON = false
	a.Trace = false

	root := &cobra.Command{
		Use:           "piv-pki",
		Short:         "issue the credentials of PIV cards",
		Version:       version(),
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			switch cmd.Name() {
			case cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd, "completion", "help":
				return nil
			}
			if p := cmd.Parent(); p != nil && p.Name() == "completion" {
				return nil
			}
			return a.loadConfig(cmd)
		},
	}
	root.SetOut(a.Out)
	root.SetErr(a.Err)
	root.SetVersionTemplate("piv-pki version {{.Version}}\n")

	pf := root.PersistentFlags()
	pf.StringVar(&a.ConfigFile, "config", "", "path to YAML, TOML, or JSON config file (default: ~/.config/piv-pki/config.*; env PIV_PKI_CONFIG)")
	pf.StringVarP(&a.Dir, "dir", "C", ".", "the PKI's directory (env PIV_PKI_DIR)")
	pf.StringVarP(&a.Reader, "reader", "r", "", "the reader whose card to use: its name, a part of it, or its number in piv-pki readers (env PIV_PKI_READER or PIV_READER)")
	pf.BoolVar(&a.JSON, "json", false, "write reports as JSON")
	pf.BoolVar(&a.Trace, "trace", false, "write each command sent to the card, and its answer, to standard error; secrets left out")

	_ = root.MarkPersistentFlagFilename("config", "yaml", "yml", "toml", "json")
	_ = root.MarkPersistentFlagDirname("dir")
	_ = root.RegisterFlagCompletionFunc("reader", cobrax.CompleteReaders(listReaders))

	caCmd := &cobra.Command{
		Use:   "ca",
		Short: "the PKI's authorities",
	}
	caCmd.AddCommand(a.caListCmd(), a.ocspResponderCmd())

	root.AddCommand(
		a.initCmd(),
		caCmd,
		a.listCmd(),
		a.enrollCmd(),
		a.verifyCmd(),
		a.serveCmd(),
		a.revokeCmd(),
		a.crlCmd(),
		a.readersCmd(),
		a.configCmd(),
	)

	cobrax.AttachExamples(root, commandExamples)
	cobrax.ApplyNoFileCompletions(root)
	return root
}

// version is the module's version, as go install or the release built it.
func version() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi.Main.Version == "" || bi.Main.Version == "(devel)" {
		return "devel"
	}
	return bi.Main.Version
}

// open is the PKI the command names, with a cleanup function that zeros any
// cached passphrases.
func (a *App) open() (*pki.PKI, func(), error) {
	pass, cleanup := a.passphrases(false)
	p, err := pki.Open(a.Dir, pass)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	return p, cleanup, nil
}

func (a *App) report(v any, text func(io.Writer) error) error {
	if a.JSON {
		return writeJSON(a.Out, v)
	}
	return text(a.Out)
}

func (a *App) initCmd() *cobra.Command {
	var (
		profileName    string
		org            string
		country        string
		baseURL        string
		agencyCode     string
		systemCode     string
		policyArc      string
		caAlg          string
		cardAlg        string
		rootName       string
		issuingName    string
		contentSigning string
	)
	cmd := &cobra.Command{
		Use:   "init",
		Short: "make a PKI from scratch: a root CA, an issuing CA and a content signing key",
		Long: "The keys are encrypted, each with a passphrase: PIV_PKI_PASSPHRASE, or asked for. " +
			"The certificate policies are fixed here, in the issuing CA's certificate: by default a new arc " +
			"of the PKI's own under 2.25, which needs no registration; --policy-arc names one of yours.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			profile, err := pki.ProfileString(profileName)
			if err != nil {
				return clierr.Usage("--profile: %v", err)
			}
			c := pki.DefaultConfig(profile, org)
			c.Country, c.BaseURL = country, baseURL
			if profile == pki.ProfilePIV {
				c.FASCN = pki.FASCNCodes{AgencyCode: agencyCode, SystemCode: systemCode}
			} else if cmd.Flags().Changed("agency-code") || cmd.Flags().Changed("system-code") {
				return clierr.Usage("a PIV-I PKI's FASC-N agency and system codes are 9999: --agency-code and --system-code are for PIV")
			}
			if policyArc != "" {
				if c.Policies, err = pki.PoliciesUnder(policyArc); err != nil {
					return clierr.Usage("--policy-arc: %v", err)
				}
			}
			if c.Algorithms.CA, err = pki.AlgorithmString(caAlg); err != nil {
				return clierr.Usage("--algorithm: %v", err)
			}
			if c.Algorithms.Card, err = pki.AlgorithmString(cardAlg); err != nil {
				return clierr.Usage("--card-algorithm: %v", err)
			}
			names := pki.DefaultNames(time.Now())
			if cmd.Flags().Changed("root") {
				names.Root = rootName
			}
			if cmd.Flags().Changed("issuing-ca") {
				names.IssuingCA = issuingName
			}
			if cmd.Flags().Changed("content-signing") {
				names.ContentSigning = contentSigning
			}
			pass, cleanup := a.passphrases(true)
			defer cleanup()
			p, err := pki.Init(a.Dir, &c, names, pass)
			if err != nil {
				return err
			}
			root, err := p.Authority(names.Root)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(root.Certificate.Raw)
			_, err = fmt.Fprintf(a.Out, "Made a %s PKI in %s.\n\nRoot CA %s, SHA-256 %s\nIssuing CA %s\nContent signing key %s\n\nPolicies:\n  authentication       %s\n  card authentication  %s\n  hardware             %s\n  content signing      %s\n",
				profile, p.Dir(), names.Root, strings.ToUpper(hex.EncodeToString(sum[:])), names.IssuingCA, names.ContentSigning,
				c.Policies.Authentication, c.Policies.CardAuth, c.Policies.Hardware, c.Policies.ContentSigning)
			return err
		},
	}
	cmd.Flags().StringVar(&profileName, "profile", pki.ProfilePIV.String(), "the credentials: piv or piv-i")
	cmd.Flags().StringVarP(&org, "organization", "o", "", "the organization every subject names")
	_ = cmd.MarkFlagRequired("organization")
	cmd.Flags().StringVar(&country, "country", "", "its two-letter country")
	cmd.Flags().StringVar(&baseURL, "base-url", "", "where CRLs and certificates are published, http only: certificates name URLs under it")
	cmd.Flags().StringVar(&agencyCode, "agency-code", "", "the FASC-N's 4-digit agency code, SP 800-87 (PIV)")
	cmd.Flags().StringVar(&systemCode, "system-code", "", "the FASC-N's 4-digit system code (PIV)")
	cmd.Flags().StringVar(&policyArc, "policy-arc", "", "an OID of yours: policies .1 to .4 under it are authentication, card authentication, hardware and content signing")
	cmd.Flags().StringVar(&caAlg, "algorithm", pki.ECCP384.String(), "the authorities' key algorithm: "+strings.Join(pki.AlgorithmStrings(), ", "))
	cmd.Flags().StringVar(&cardAlg, "card-algorithm", pki.ECCP256.String(), "the cards' key algorithm")
	cmd.Flags().StringVar(&rootName, "root", "", "the root CA's name")
	cmd.Flags().StringVar(&issuingName, "issuing-ca", "", "the issuing CA's name")
	cmd.Flags().StringVar(&contentSigning, "content-signing", "", "the content signing key's name")

	_ = cmd.RegisterFlagCompletionFunc("profile", completeProfiles)
	_ = cmd.RegisterFlagCompletionFunc("algorithm", completeAlgorithms)
	_ = cmd.RegisterFlagCompletionFunc("card-algorithm", completeAlgorithms)
	for _, name := range []string{
		"organization", "country", "base-url", "agency-code", "system-code",
		"policy-arc", "root", "issuing-ca", "content-signing",
	} {
		_ = cmd.RegisterFlagCompletionFunc(name, cobra.NoFileCompletions)
	}
	return cmd
}

func (a *App) caListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "list the authorities: CAs and content signing keys",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			p, cleanup, err := a.open()
			if err != nil {
				return err
			}
			defer cleanup()
			as, err := p.Authorities()
			if err != nil {
				return err
			}
			type entry struct {
				*pki.Authority

				Subject  string    `json:"subject"`
				NotAfter time.Time `json:"not_after"`
			}
			out := make([]entry, 0, len(as))
			for _, auth := range as {
				out = append(out, entry{auth, auth.Certificate.Subject.String(), auth.Certificate.NotAfter})
			}
			return a.report(out, func(w io.Writer) error {
				s := sheet.New(w)
				s.Header("name", "role", "issuer", "expires", "subject")
				for _, auth := range as {
					s.Row(auth.Name, auth.Role.String(), auth.Issuer, auth.Certificate.NotAfter.Format(time.DateOnly), auth.Certificate.Subject.String())
				}
				return s.Flush()
			})
		},
	}
}

func (a *App) listCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "list every certificate the PKI has issued",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			p, cleanup, err := a.open()
			if err != nil {
				return err
			}
			defer cleanup()
			rs, err := p.Records()
			if err != nil {
				return err
			}
			return a.report(rs, func(w io.Writer) error {
				s := sheet.New(w)
				s.Header("serial", "kind", "issuer", "expires", "status", "subject")
				for i := range rs {
					r := &rs[i]
					status := "valid"
					if r.Revoked != nil {
						status = "revoked: " + r.Revoked.Reason.String()
					}
					s.Row(r.Serial, r.Kind, r.Issuer, r.NotAfter.Format(time.DateOnly), status, r.Subject)
				}
				return s.Flush()
			})
		},
	}
}

func (a *App) revokeCmd() *cobra.Command {
	var (
		reasonName string
		serial     string
		cardUUID   string
	)
	cmd := &cobra.Command{
		Use:   "revoke",
		Short: "revoke a certificate, or every certificate of a card, and sign its issuer's CRL",
		Long:  "--card revokes every certificate of a card, by its Card UUID: a card lost, or replaced.",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if (serial == "") == (cardUUID == "") {
				return clierr.Usage("specify either --serial or --card")
			}
			reason, err := pki.ReasonString(reasonName)
			if err != nil {
				return clierr.Usage("--reason: %v", err)
			}
			p, cleanup, err := a.open()
			if err != nil {
				return err
			}
			defer cleanup()
			var revoked []pki.Record
			if serial != "" {
				r, err := p.Revoke(serial, reason)
				if err != nil {
					return err
				}
				revoked = []pki.Record{r}
			} else if revoked, err = p.RevokeCard(cardUUID, reason); err != nil {
				return err
			}
			issuers := map[string]bool{}
			for i := range revoked {
				_, _ = fmt.Fprintf(a.Out, "Revoked %s, %s: %s.\n", revoked[i].Serial, revoked[i].Subject, reason)
				issuers[revoked[i].Issuer] = true
			}
			for _, name := range slices.Sorted(maps.Keys(issuers)) {
				if _, err := p.CRL(name, pki.DefaultCRLValidity); err != nil {
					return fmt.Errorf("revoked, but the CRL of %s: %w; sign it with piv-pki crl --ca %s", name, err, name)
				}
				_, _ = fmt.Fprintf(a.Out, "Signed the CRL of %s.\n", name)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&reasonName, "reason", pki.ReasonUnspecified.String(), "why: "+strings.Join(pki.ReasonStrings(), ", "))
	cmd.Flags().StringVar(&serial, "serial", "", "the certificate's serial, in hex")
	cmd.Flags().StringVar(&cardUUID, "card", "", "the card's Card UUID")
	cmd.MarkFlagsMutuallyExclusive("serial", "card")
	cmd.MarkFlagsOneRequired("serial", "card")
	_ = cmd.RegisterFlagCompletionFunc("reason", completeReasons)
	_ = cmd.RegisterFlagCompletionFunc("serial", a.completeRevocableSerials)
	_ = cmd.RegisterFlagCompletionFunc("card", a.completeRevocableCards)
	return cmd
}

func (a *App) crlCmd() *cobra.Command {
	var (
		cas  []string
		days int
	)
	cmd := &cobra.Command{
		Use:   "crl",
		Short: "sign the CAs' CRLs again, and write their certificate bundles, into publish/",
		Long:  "A CRL lasts --days, never past its CA's expiry: sign it again before then.",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if days <= 0 {
				return clierr.Usage("--days: a CRL lasts at least a day")
			}
			p, cleanup, err := a.open()
			if err != nil {
				return err
			}
			defer cleanup()
			names := cas
			if len(names) == 0 {
				as, err := p.Authorities()
				if err != nil {
					return err
				}
				for _, auth := range as {
					if auth.Role == pki.RoleRoot || auth.Role == pki.RoleIssuing {
						names = append(names, auth.Name)
					}
				}
			}
			for _, name := range names {
				if _, err := p.CRL(name, time.Duration(days)*24*time.Hour); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(a.Out, "Signed the CRL of %s.\n", name)
			}
			if err := p.PublishCertificates(); err != nil {
				return err
			}
			_, err = fmt.Fprintln(a.Out, "Wrote the CAs' certificate bundles.")
			return err
		},
	}
	cmd.Flags().StringSliceVar(&cas, "ca", nil, "only these CAs; every CA by default")
	cmd.Flags().IntVar(&days, "days", int(pki.DefaultCRLValidity/(24*time.Hour)), "how many days the CRL lasts")
	_ = cmd.RegisterFlagCompletionFunc("ca", a.completeCAs)
	_ = cmd.RegisterFlagCompletionFunc("days", completeCRLDays)
	return cmd
}

func writeJSON(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(v)
}
