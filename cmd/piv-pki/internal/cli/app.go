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
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	pki "github.com/smartcard-go/piv-pki"
)

// App holds I/O streams and global flags for one CLI invocation.
type App struct {
	Out io.Writer
	Err io.Writer

	dir     string
	jsonOut bool
}

// Execute runs the piv-pki CLI and returns the process exit code.
func Execute(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	app := &App{Out: stdout, Err: stderr}
	cmd := app.NewRootCmd()
	cmd.SetArgs(args)

	if err := cmd.ExecuteContext(ctx); err != nil {
		_, _ = fmt.Fprintln(stderr, "piv-pki:", err)
		return 1
	}
	return 0
}

// NewRootCmd constructs the root Cobra command and its subcommands.
func (a *App) NewRootCmd() *cobra.Command {
	a.Out = cmp.Or(a.Out, io.Discard)
	a.Err = cmp.Or(a.Err, io.Discard)
	a.dir = cmp.Or(os.Getenv("PIV_PKI_DIR"), ".")

	root := &cobra.Command{
		Use:           "piv-pki",
		Short:         "issue the credentials of PIV cards",
		Version:       version(),
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	root.SetOut(a.Out)
	root.SetErr(a.Err)
	root.SetVersionTemplate("piv-pki version {{.Version}}\n")

	root.PersistentFlags().StringVarP(&a.dir, "dir", "C", a.dir, "the PKI's directory")
	root.PersistentFlags().BoolVar(&a.jsonOut, "json", false, "write reports as JSON")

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
	)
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
	p, err := pki.Open(a.dir, pass)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	return p, cleanup, nil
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
				return err
			}
			c := pki.DefaultConfig(profile, org)
			c.Country, c.BaseURL = country, baseURL
			if profile == pki.ProfilePIV {
				c.FASCN = pki.FASCNCodes{AgencyCode: agencyCode, SystemCode: systemCode}
			} else if cmd.Flags().Changed("agency-code") || cmd.Flags().Changed("system-code") {
				return errors.New("a PIV-I PKI's FASC-N agency and system codes are 9999: --agency-code and --system-code are for PIV")
			}
			if policyArc != "" {
				if c.Policies, err = pki.PoliciesUnder(policyArc); err != nil {
					return err
				}
			}
			if c.Algorithms.CA, err = pki.AlgorithmString(caAlg); err != nil {
				return err
			}
			if c.Algorithms.Card, err = pki.AlgorithmString(cardAlg); err != nil {
				return err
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
			p, err := pki.Init(a.dir, &c, names, pass)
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
			if a.jsonOut {
				type entry struct {
					*pki.Authority
					Subject  string    `json:"subject"`
					NotAfter time.Time `json:"not_after"`
				}
				out := make([]entry, 0, len(as))
				for _, auth := range as {
					out = append(out, entry{auth, auth.Certificate.Subject.String(), auth.Certificate.NotAfter})
				}
				return writeJSON(a.Out, out)
			}
			tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "NAME\tROLE\tISSUER\tEXPIRES\tSUBJECT")
			for _, auth := range as {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", auth.Name, auth.Role, auth.Issuer, auth.Certificate.NotAfter.Format(time.DateOnly), auth.Certificate.Subject)
			}
			return tw.Flush()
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
			if a.jsonOut {
				return writeJSON(a.Out, rs)
			}
			tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "SERIAL\tKIND\tISSUER\tEXPIRES\tSTATUS\tSUBJECT")
			for i := range rs {
				r := &rs[i]
				status := "valid"
				if r.Revoked != nil {
					status = "revoked: " + r.Revoked.Reason.String()
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.Serial, r.Kind, r.Issuer, r.NotAfter.Format(time.DateOnly), status, r.Subject)
			}
			return tw.Flush()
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
				return errors.New("specify either --serial or --card")
			}
			reason, err := pki.ReasonString(reasonName)
			if err != nil {
				return err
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
			p, cleanup, err := a.open()
			if err != nil {
				return err
			}
			defer cleanup()
			if days <= 0 {
				return errors.New("--days: a CRL lasts at least a day")
			}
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
	return cmd
}

func writeJSON(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(v)
}
