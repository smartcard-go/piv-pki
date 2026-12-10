// Command piv-pki issues the credentials of PIV cards: the certificates for
// a card's keys, and the objects its issuer signs.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/urfave/cli/v3"

	pki "github.com/smartcard-go/piv-pki"
)

func main() { os.Exit(run(os.Args, os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := newApp(stdout, stderr).Run(ctx, args); err != nil {
		_, _ = fmt.Fprintln(stderr, "piv-pki:", err)
		return 1
	}
	return 0
}

func newApp(stdout, stderr io.Writer) *cli.Command {
	return &cli.Command{
		Name:                  "piv-pki",
		Usage:                 "issue the credentials of PIV cards",
		Version:               version(),
		Writer:                stdout,
		ErrWriter:             stderr,
		EnableShellCompletion: true,
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "dir", Aliases: []string{"C"}, Value: ".", Usage: "the PKI's `DIRECTORY`", Sources: cli.EnvVars("PIV_PKI_DIR")},
			&cli.BoolFlag{Name: "json", Usage: "write reports as JSON"},
		},
		Commands: []*cli.Command{
			initCommand(),
			{Name: "ca", Usage: "the PKI's authorities", Commands: []*cli.Command{
				{Name: "list", Usage: "list the authorities: CAs and content signing keys", Action: caList},
				ocspResponderCommand(),
			}},
			{Name: "list", Usage: "list every certificate the PKI has issued", Action: list},
			enrollCommand(),
			verifyCommand(),
			serveCommand(),
			revokeCommand(),
			crlCommand(),
		},
	}
}

// version is the module's version, as go install or the release built it.
func version() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi.Main.Version == "" || bi.Main.Version == "(devel)" {
		return "devel"
	}
	return bi.Main.Version
}

func initCommand() *cli.Command {
	return &cli.Command{
		Name:  "init",
		Usage: "make a PKI from scratch: a root CA, an issuing CA and a content signing key",
		Description: "The keys are encrypted, each with a passphrase: PIV_PKI_PASSPHRASE, or asked for. " +
			"The certificate policies are fixed here, in the issuing CA's certificate: by default a new arc " +
			"of the PKI's own under 2.25, which needs no registration; --policy-arc names one of yours.",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "profile", Value: pki.ProfilePIV.String(), Usage: "the credentials: piv or piv-i"},
			&cli.StringFlag{Name: "organization", Aliases: []string{"o"}, Required: true, Usage: "the `ORGANIZATION` every subject names"},
			&cli.StringFlag{Name: "country", Usage: "its two-letter `COUNTRY`"},
			&cli.StringFlag{Name: "base-url", Usage: "where CRLs and certificates are published, http only: certificates name `URL`s under it"},
			&cli.StringFlag{Name: "agency-code", Usage: "the FASC-N's 4-digit agency `CODE`, SP 800-87 (PIV)"},
			&cli.StringFlag{Name: "system-code", Usage: "the FASC-N's 4-digit system `CODE` (PIV)"},
			&cli.StringFlag{Name: "policy-arc", Usage: "an `OID` of yours: policies .1 to .4 under it are authentication, card authentication, hardware and content signing"},
			&cli.StringFlag{Name: "algorithm", Value: pki.ECCP384.String(), Usage: "the authorities' key `ALGORITHM`: " + strings.Join(pki.AlgorithmStrings(), ", ")},
			&cli.StringFlag{Name: "card-algorithm", Value: pki.ECCP256.String(), Usage: "the cards' key `ALGORITHM`"},
			&cli.StringFlag{Name: "root", Usage: "the root CA's `NAME`"},
			&cli.StringFlag{Name: "issuing-ca", Usage: "the issuing CA's `NAME`"},
			&cli.StringFlag{Name: "content-signing", Usage: "the content signing key's `NAME`"},
		},
		Action: initPKI,
	}
}

func initPKI(_ context.Context, cmd *cli.Command) error {
	profile, err := pki.ProfileString(cmd.String("profile"))
	if err != nil {
		return err
	}
	c := pki.DefaultConfig(profile, cmd.String("organization"))
	c.Country, c.BaseURL = cmd.String("country"), cmd.String("base-url")
	if profile == pki.ProfilePIV {
		c.FASCN = pki.FASCNCodes{AgencyCode: cmd.String("agency-code"), SystemCode: cmd.String("system-code")}
	} else if cmd.IsSet("agency-code") || cmd.IsSet("system-code") {
		return errors.New("a PIV-I PKI's FASC-N agency and system codes are 9999: --agency-code and --system-code are for PIV")
	}
	if arc := cmd.String("policy-arc"); arc != "" {
		if c.Policies, err = pki.PoliciesUnder(arc); err != nil {
			return err
		}
	}
	if c.Algorithms.CA, err = pki.AlgorithmString(cmd.String("algorithm")); err != nil {
		return err
	}
	if c.Algorithms.Card, err = pki.AlgorithmString(cmd.String("card-algorithm")); err != nil {
		return err
	}
	names := pki.DefaultNames(time.Now())
	for flag, name := range map[string]*string{"root": &names.Root, "issuing-ca": &names.IssuingCA, "content-signing": &names.ContentSigning} {
		if cmd.IsSet(flag) {
			*name = cmd.String(flag)
		}
	}
	pass, cleanup := passphrases(cmd, true)
	defer cleanup()
	p, err := pki.Init(cmd.Root().String("dir"), &c, names, pass)
	if err != nil {
		return err
	}
	root, err := p.Authority(names.Root)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(root.Certificate.Raw)
	w := cmd.Root().Writer
	_, err = fmt.Fprintf(w, "Made a %s PKI in %s.\n\nRoot CA %s, SHA-256 %s\nIssuing CA %s\nContent signing key %s\n\nPolicies:\n  authentication       %s\n  card authentication  %s\n  hardware             %s\n  content signing      %s\n",
		profile, p.Dir(), names.Root, strings.ToUpper(hex.EncodeToString(sum[:])), names.IssuingCA, names.ContentSigning,
		c.Policies.Authentication, c.Policies.CardAuth, c.Policies.Hardware, c.Policies.ContentSigning)
	return err
}

// open is the PKI the command names, with a cleanup function that zeros any
// cached passphrases.
func open(cmd *cli.Command) (*pki.PKI, func(), error) {
	pass, cleanup := passphrases(cmd, false)
	p, err := pki.Open(cmd.Root().String("dir"), pass)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	return p, cleanup, nil
}

func caList(_ context.Context, cmd *cli.Command) error {
	p, cleanup, err := open(cmd)
	if err != nil {
		return err
	}
	defer cleanup()
	as, err := p.Authorities()
	if err != nil {
		return err
	}
	w := cmd.Root().Writer
	if cmd.Root().Bool("json") {
		type entry struct {
			*pki.Authority
			Subject  string    `json:"subject"`
			NotAfter time.Time `json:"not_after"`
		}
		out := make([]entry, 0, len(as))
		for _, a := range as {
			out = append(out, entry{a, a.Certificate.Subject.String(), a.Certificate.NotAfter})
		}
		return writeJSON(w, out)
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tROLE\tISSUER\tEXPIRES\tSUBJECT")
	for _, a := range as {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", a.Name, a.Role, a.Issuer, a.Certificate.NotAfter.Format(time.DateOnly), a.Certificate.Subject)
	}
	return tw.Flush()
}

func list(_ context.Context, cmd *cli.Command) error {
	p, cleanup, err := open(cmd)
	if err != nil {
		return err
	}
	defer cleanup()
	rs, err := p.Records()
	if err != nil {
		return err
	}
	w := cmd.Root().Writer
	if cmd.Root().Bool("json") {
		return writeJSON(w, rs)
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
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
}

func revokeCommand() *cli.Command {
	return &cli.Command{
		Name:        "revoke",
		Usage:       "revoke a certificate, or every certificate of a card, and sign its issuer's CRL",
		Description: "--card revokes every certificate of a card, by its Card UUID: a card lost, or replaced.",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "reason", Value: pki.ReasonUnspecified.String(), Usage: "why: " + strings.Join(pki.ReasonStrings(), ", ")},
		},
		MutuallyExclusiveFlags: []cli.MutuallyExclusiveFlags{{Required: true, Flags: [][]cli.Flag{
			{&cli.StringFlag{Name: "serial", Usage: "the certificate's `SERIAL`, in hex"}},
			{&cli.StringFlag{Name: "card", Usage: "the card's Card `UUID`"}},
		}}},
		Action: revoke,
	}
}

func revoke(_ context.Context, cmd *cli.Command) error {
	reason, err := pki.ReasonString(cmd.String("reason"))
	if err != nil {
		return err
	}
	p, cleanup, err := open(cmd)
	if err != nil {
		return err
	}
	defer cleanup()
	var revoked []pki.Record
	if serial := cmd.String("serial"); serial != "" {
		r, err := p.Revoke(serial, reason)
		if err != nil {
			return err
		}
		revoked = []pki.Record{r}
	} else if revoked, err = p.RevokeCard(cmd.String("card"), reason); err != nil {
		return err
	}
	w := cmd.Root().Writer
	issuers := map[string]bool{}
	for i := range revoked {
		_, _ = fmt.Fprintf(w, "Revoked %s, %s: %s.\n", revoked[i].Serial, revoked[i].Subject, reason)
		issuers[revoked[i].Issuer] = true
	}
	for name := range issuers {
		if _, err := p.CRL(name, pki.DefaultCRLValidity); err != nil {
			return fmt.Errorf("revoked, but the CRL of %s: %w; sign it with piv-pki crl --ca %s", name, err, name)
		}
		_, _ = fmt.Fprintf(w, "Signed the CRL of %s.\n", name)
	}
	return nil
}

func crlCommand() *cli.Command {
	return &cli.Command{
		Name:        "crl",
		Usage:       "sign the CAs' CRLs again, and write their certificate bundles, into publish/",
		Description: "A CRL lasts --days, never past its CA's expiry: sign it again before then.",
		Flags: []cli.Flag{
			&cli.StringSliceFlag{Name: "ca", Usage: "only these `CA`s; every CA by default"},
			&cli.IntFlag{Name: "days", Value: int(pki.DefaultCRLValidity / (24 * time.Hour)), Usage: "how many `DAYS` the CRL lasts"},
		},
		Action: crl,
	}
}

func crl(_ context.Context, cmd *cli.Command) error {
	p, cleanup, err := open(cmd)
	if err != nil {
		return err
	}
	defer cleanup()
	if cmd.Int("days") <= 0 {
		return errors.New("--days: a CRL lasts at least a day")
	}
	names := cmd.StringSlice("ca")
	if len(names) == 0 {
		as, err := p.Authorities()
		if err != nil {
			return err
		}
		for _, a := range as {
			if a.Role == pki.RoleRoot || a.Role == pki.RoleIssuing {
				names = append(names, a.Name)
			}
		}
	}
	for _, name := range names {
		if _, err := p.CRL(name, time.Duration(cmd.Int("days"))*24*time.Hour); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(cmd.Root().Writer, "Signed the CRL of %s.\n", name)
	}
	if err := p.PublishCertificates(); err != nil {
		return err
	}
	_, err = fmt.Fprintln(cmd.Root().Writer, "Wrote the CAs' certificate bundles.")
	return err
}

func writeJSON(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(v)
}
