package cli

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/spf13/cobra"

	pki "github.com/smartcard-go/piv-pki"
	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/gen/go/pivpki/v1/pivpkiv1connect"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
)

func (a *App) rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "root",
		Short: "offline air-gapped Root CA helpers",
	}
	root.AddCommand(a.rootInitCmd(), a.rootSignCSRCmd(), a.rootImportCertCmd())
	return root
}

func (a *App) rootImportCertCmd() *cobra.Command {
	var (
		name     string
		certPath string
	)
	cmd := &cobra.Command{
		Use:   "import-cert",
		Short: "import an offline-signed Issuing CA certificate into piv-pki-server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if certPath == "" {
				return clierr.Usage("--cert is required")
			}
			pemBytes, err := os.ReadFile(certPath)
			if err != nil {
				return err
			}
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			resp, err := pivpkiv1connect.NewPKIServiceClient(cc).ImportIssuingCert(cmd.Context(), &v1.ImportIssuingCertRequest{
				Name:    name,
				CertPem: string(pemBytes),
			})
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Imported Issuing CA %s (serial %s)\n",
				resp.GetIssuing().GetName(), resp.GetIssuing().GetSerial())
			for _, extra := range resp.GetAuthorities() {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  bootstrapped %s (%s, serial %s)\n",
					extra.GetName(), extra.GetRole(), extra.GetSerial())
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "name", "issuing", "authority name")
	cmd.Flags().StringVar(&certPath, "cert", "issuing.pem", "signed Issuing CA certificate PEM")
	return cmd
}

func (a *App) rootInitCmd() *cobra.Command {
	var (
		org     string
		country string
		baseURL string
		profile string
		outCert string
		outKey  string
	)
	initC := &cobra.Command{
		Use:   "init",
		Short: "generate an offline Root CA certificate and PBES2-encrypted key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if org == "" {
				return clierr.Usage("--org is required")
			}
			prof := pki.ProfilePIVI
			if strings.EqualFold(profile, "piv") {
				prof = pki.ProfilePIV
			}
			cfg := pki.DefaultConfig(prof, org)
			cfg.Country = country
			cfg.BaseURL = baseURL
			pw, cleanup := a.passphrases(true)
			defer cleanup()
			pass, err := pw("root")
			if err != nil {
				return err
			}
			defer clear(pass)
			key, err := cfg.Algorithms.CA.Generate()
			if err != nil {
				return err
			}
			tmpl, err := cfg.RootTemplate("root", time.Now().UTC())
			if err != nil {
				return err
			}
			cert, err := pki.SignCertificate(tmpl, tmpl, key.Public(), key)
			if err != nil {
				return err
			}
			enc, err := pkcs8.Encrypt(key, pass)
			if err != nil {
				return err
			}
			if err := os.WriteFile(outKey, enc, 0o600); err != nil {
				return err
			}
			if err := os.WriteFile(outCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o644); err != nil { //nolint:gosec // public certificate PEM
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Created offline Root CA:\n  cert: %s (serial %s)\n  key:  %s\n", outCert, pki.SerialHex(cert.SerialNumber), outKey)
			return nil
		},
	}
	initC.Flags().StringVar(&org, "org", "", "organization name")
	initC.Flags().StringVar(&country, "country", "", "two-letter country code")
	initC.Flags().StringVar(&baseURL, "base-url", "", "http:// base URL for CRL/AIA")
	initC.Flags().StringVar(&profile, "profile", "piv-i", "piv or piv-i")
	initC.Flags().StringVar(&outCert, "out-cert", "root.pem", "output certificate PEM path")
	initC.Flags().StringVar(&outKey, "out-key", "root.key.pem", "output encrypted PKCS#8 key PEM path")
	return initC
}

func (a *App) rootSignCSRCmd() *cobra.Command {
	var (
		rootCertPath string
		rootKeyPath  string
		csrPath      string
		signedOut    string
		days         int
	)
	signC := &cobra.Command{
		Use:   "sign-csr",
		Short: "sign an Issuing CA CSR using an offline Root CA",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rcBytes, err := os.ReadFile(rootCertPath)
			if err != nil {
				return err
			}
			rb, _ := pem.Decode(rcBytes)
			if rb == nil {
				return errors.New("invalid root cert PEM")
			}
			rootCert, err := x509.ParseCertificate(rb.Bytes)
			if err != nil {
				return err
			}
			rkBytes, err := os.ReadFile(rootKeyPath)
			if err != nil {
				return err
			}
			pw, cleanup := a.passphrases(false)
			defer cleanup()
			pass, err := pw("root")
			if err != nil {
				return err
			}
			defer clear(pass)
			rootKey, err := pkcs8.Decrypt(rkBytes, pass)
			if err != nil {
				return err
			}
			csrBytes, err := os.ReadFile(csrPath)
			if err != nil {
				return err
			}
			cb, _ := pem.Decode(csrBytes)
			if cb == nil {
				return errors.New("invalid CSR PEM")
			}
			csr, err := x509.ParseCertificateRequest(cb.Bytes)
			if err != nil {
				return err
			}
			if err := csr.CheckSignature(); err != nil {
				return err
			}
			now := time.Now().UTC()
			tmpl := &x509.Certificate{
				Subject:               csr.Subject,
				NotBefore:             now.Add(-5 * 60 * 1e9),
				NotAfter:              now.AddDate(0, 0, days),
				BasicConstraintsValid: true,
				IsCA:                  true,
				MaxPathLen:            0,
				MaxPathLenZero:        true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}
			cert, err := pki.SignCertificate(tmpl, rootCert, csr.PublicKey, rootKey)
			if err != nil {
				return err
			}
			if err := os.WriteFile(signedOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o644); err != nil { //nolint:gosec // public certificate PEM
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Signed Issuing CA certificate: %s (serial %s)\n", signedOut, pki.SerialHex(cert.SerialNumber))
			return nil
		},
	}
	signC.Flags().StringVar(&rootCertPath, "root-cert", "root.pem", "root CA certificate PEM")
	signC.Flags().StringVar(&rootKeyPath, "root-key", "root.key.pem", "encrypted root CA key PEM")
	signC.Flags().StringVar(&csrPath, "csr", "issuing.csr.pem", "issuing CA CSR PEM")
	signC.Flags().StringVar(&signedOut, "out", "issuing.pem", "output signed certificate PEM")
	signC.Flags().IntVar(&days, "days", 3650, "validity in days")
	return signC
}
