package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	connect "connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	pki "github.com/smartcard-go/piv-pki"
	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1"
	"github.com/smartcard-go/piv-pki/gen/go/pivpki/v1/pivpkiv1connect"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
	"github.com/spf13/cobra"
)

func (a *App) serverURL() (string, error) {
	u := strings.TrimSpace(a.Server)
	if u == "" {
		u = strings.TrimSpace(os.Getenv("PIV_PKI_SERVER"))
	}
	if u == "" {
		return "", clierr.Usage("set --server or PIV_PKI_SERVER")
	}
	return strings.TrimRight(u, "/"), nil
}

func (a *App) authToken() string {
	if a.Token != "" {
		return a.Token
	}
	return os.Getenv("PIV_PKI_TOKEN")
}

func (a *App) rpcClient(useAuth bool) (*connect.Client, error) {
	baseURL, err := a.serverURL()
	if err != nil {
		return nil, err
	}
	hc := &http.Client{}
	if a.Insecure {
		hc.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // user-requested --insecure for homelab self-signed TLS
		}
	}
	tr := connecthttp.NewTransport(hc, baseURL)
	if !useAuth {
		return connect.NewClient(tr), nil
	}
	tok := a.authToken()
	var interceptors []connect.ClientInterceptor
	if tok != "" {
		interceptors = append(interceptors, func(next connect.ClientFunc) connect.ClientFunc {
			return func(ctx context.Context, spec connect.Spec) (connect.ClientStream, error) {
				ctx, ci := connect.NewClientContext(ctx)
				ci.RequestHeader().Set("Authorization", "Bearer "+tok)
				return next(ctx, spec)
			}
		})
	}
	return connect.NewClient(tr, interceptors...), nil
}

func (a *App) runRemoteEnroll(ctx context.Context, cmd *cobra.Command, token string, maxObjSize int, adminAlgStr string, outEscrow string) error {
	cc, err := a.rpcClient(false)
	if err != nil {
		return err
	}
	ec := pivpkiv1connect.NewEnrollmentServiceClient(cc)
	plan, err := ec.GetEnrollment(ctx, &v1.EnrollmentTokenRequest{Token: token})
	if err != nil {
		return fmt.Errorf("fetch enrollment plan: %w", err)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Enrolling card %s for %s (slots: %s)\n",
		plan.GetCard().GetCardUuid(), plan.GetCardholder().GetName(), strings.Join(plan.GetSlots(), ", "))

	adminHex, err := a.secret("PIV_ADMIN_KEY", "PIV Administration Key (hex): ")
	if err != nil {
		return err
	}
	defer clear(adminHex)
	adminKey, err := hex.DecodeString(strings.TrimSpace(string(adminHex)))
	if err != nil {
		return clierr.Usage("PIV_ADMIN_KEY must be hex: %v", err)
	}
	defer clear(adminKey)

	var adminAlg piv.Algorithm
	if adminAlgStr != "" {
		var ok bool
		adminAlg, ok = administrationAlgorithms[strings.ToLower(adminAlgStr)]
		if !ok {
			return clierr.Usage("unknown --admin-algorithm %q", adminAlgStr)
		}
	}

	pinSrc, cleanupPIN := a.pinSource()
	defer cleanupPIN()

	keyAlg := pivAlgorithmFromString(plan.GetKeyAlgorithm())
	if maxObjSize <= 0 {
		maxObjSize = int(plan.GetMaxObjectSize())
	}

	return a.withCard(ctx, func(reader pcsc.Reader, card *piv.Card) error {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Using reader: %s\n", reader)
		if err := authenticateAdmin(ctx, card, adminKey, adminAlg); err != nil {
			return fmt.Errorf("authenticate admin: %w", err)
		}

		// 1. Generate asymmetric keys on-card (except escrowed 9D which server generates).
		var pubKeys []*v1.SlotPublicKey
		for _, slotName := range plan.GetSlots() {
			sl, err := parseCLISlot(slotName)
			if err != nil {
				return err
			}
			if sl == piv.SlotKeyManagement && plan.GetEscrow_9D() {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  slot %s: will be generated & escrowed by CA\n", slotName)
				continue
			}
			k, err := card.GenerateKey(ctx, sl, keyAlg)
			if err != nil {
				return fmt.Errorf("generate key in slot %s: %w", slotName, err)
			}
			spki, err := x509.MarshalPKIXPublicKey(k.Public())
			if err != nil {
				return err
			}
			pubKeys = append(pubKeys, &v1.SlotPublicKey{Slot: slotName, SpkiDer: spki})
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  slot %s: generated %s key\n", slotName, plan.GetKeyAlgorithm())
		}

		// 1b. Optional Secure Messaging key for CVC.
		var smSPKI []byte
		if plan.GetIssueCvc() {
			smPub, err := card.GenerateSecureMessagingKey(ctx, piv.ECCP256)
			if err != nil {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: generate SM key failed (skipping CVC): %v\n", err)
			} else if der, err := x509.MarshalPKIXPublicKey(smPub); err == nil {
				smSPKI = der
			}
		}

		// 2. Submit public keys to CA server and receive signed certificates & objects.
		art, err := ec.SubmitPublicKeys(ctx, &v1.SubmitPublicKeysRequest{
			Token:         token,
			Keys:          pubKeys,
			SmSpkiDer:     smSPKI,
			MaxObjectSize: int32(maxObjSize),
		})
		if err != nil {
			return fmt.Errorf("submit public keys: %w", err)
		}

		// 3. Write certificates to card slots.
		for _, slArt := range art.GetSlots() {
			sl, err := parseCLISlot(slArt.GetSlot())
			if err != nil {
				return err
			}
			cert, err := x509.ParseCertificate(slArt.GetCertDer())
			if err != nil {
				return err
			}
			if len(slArt.GetPrivateKeyPkcs8Der()) > 0 {
				if outEscrow != "" {
					p := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: slArt.GetPrivateKeyPkcs8Der()})
					if err := os.WriteFile(outEscrow, p, 0o600); err != nil {
						return fmt.Errorf("write escrowed key: %w", err)
					}
					clear(p)
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  slot %s: wrote escrowed PKCS#8 key to %s (import via vendor tool)\n", slArt.GetSlot(), outEscrow)
				} else {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "note: slot %s was escrowed on the server; recover later with `piv-pki recover` (standard SP 800-73-5 omits private-key import)\n", slArt.GetSlot())
				}
			}
			if err := card.PutCertificate(ctx, sl, cert); err != nil {
				return fmt.Errorf("write cert to slot %s: %w", slArt.GetSlot(), err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  slot %s: wrote certificate (serial %s)\n", slArt.GetSlot(), slArt.GetSerial())
		}

		// 4. Write PIV data objects.
		writtenTags := []tlv.Tag{}
		putRaw := func(tag tlv.Tag, data []byte, label string) error {
			if len(data) == 0 {
				return nil
			}
			if err := card.PutObject(ctx, tag, data); err != nil {
				return fmt.Errorf("write %s (%X): %w", label, uint32(tag), err)
			}
			writtenTags = append(writtenTags, tag)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  object %s: written (%d bytes)\n", label, len(data))
			return nil
		}
		if err := putRaw(piv.ObjectCapability, art.GetCccDer(), "CCC"); err != nil {
			return err
		}
		if err := putRaw(piv.ObjectCHUID, art.GetChuidDer(), "CHUID"); err != nil {
			return err
		}
		if err := putRaw(piv.ObjectPrintedInformation, art.GetPrintedInfoDer(), "PrintedInformation"); err != nil {
			return err
		}
		if err := putRaw(piv.ObjectFacialImage, art.GetFacialImageDer(), "FacialImage"); err != nil {
			return err
		}
		if err := putRaw(piv.ObjectFingerprints, art.GetFingerprintsDer(), "Fingerprints"); err != nil {
			return err
		}
		if len(art.GetDiscoveryDer()) > 0 {
			if err := card.PutObject(ctx, piv.ObjectDiscovery, art.GetDiscoveryDer()); err != nil && !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: write Discovery object: %v\n", err)
			}
		}
		if len(art.GetCvcDer()) > 0 {
			if cvcTag, ok := piv.SlotSecureMessaging.CertificateObject(); ok {
				if err := card.PutObject(ctx, cvcTag, art.GetCvcDer()); err != nil {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: write CVC: %v\n", err)
				} else {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  object CVC: written (%d bytes)\n", len(art.GetCvcDer()))
				}
			}
		}

		// 5. Verify PIN and read back written objects to sign SecurityObject (EF.SO).
		ref, err := card.PrimaryPIN(ctx)
		if err != nil {
			return err
		}
		pin, err := pinSrc(ref)
		if err != nil {
			return err
		}
		err = card.VerifyPIN(ctx, ref, pin)
		clear(pin)
		if err != nil {
			return fmt.Errorf("verify PIN: %w", err)
		}

		var digests []*v1.ObjectDigest
		for _, tag := range writtenTags {
			val, err := card.Object(ctx, tag)
			if err != nil {
				return fmt.Errorf("read back object %X: %w", uint32(tag), err)
			}
			digests = append(digests, &v1.ObjectDigest{Tag: uint32(tag), Data: val})
		}
		if disc, err := card.Object(ctx, piv.ObjectDiscovery); err == nil {
			digests = append(digests, &v1.ObjectDigest{Tag: uint32(piv.ObjectDiscovery), Data: disc})
		}

		done, err := ec.CompleteEnrollment(ctx, &v1.CompleteEnrollmentRequest{
			Token:   token,
			Objects: digests,
		})
		if err != nil {
			return fmt.Errorf("complete enrollment: %w", err)
		}
		if err := card.PutObject(ctx, piv.ObjectSecurityObject, done.GetSecurityObjectDer()); err != nil {
			return fmt.Errorf("write SecurityObject: %w", err)
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Enrollment complete! Card %s is now active.\n", done.GetCard().GetCardUuid())
		return nil
	})
}

func authenticateAdmin(ctx context.Context, card *piv.Card, key []byte, alg piv.Algorithm) error {
	algs := []piv.Algorithm{alg}
	if alg == 0 {
		switch len(key) {
		case 16:
			algs = []piv.Algorithm{piv.AES128}
		case 24:
			algs = []piv.Algorithm{piv.AES192, piv.TripleDES}
		case 32:
			algs = []piv.Algorithm{piv.AES256}
		default:
			return fmt.Errorf("admin key must be 16, 24, or 32 bytes (got %d)", len(key))
		}
	}
	var last error
	for _, a := range algs {
		if err := card.AuthenticateAdministrator(ctx, a, key); err == nil {
			return nil
		} else {
			last = err
		}
	}
	return last
}

func (a *App) recoverCmd() *cobra.Command {
	var (
		keyID       string
		outKey      string
		outCert     string
		slotStr     string
		installCert bool
		adminAlgStr string
	)
	cmd := &cobra.Command{
		Use:   "recover",
		Short: "recover an escrowed 9D key from piv-pki-server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if keyID == "" {
				return clierr.Usage("--key-id is required")
			}
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			ec := pivpkiv1connect.NewEnrollmentServiceClient(cc)
			resp, err := ec.RecoverKey(cmd.Context(), &v1.RecoverKeyRequest{
				KeyId:      keyID,
				Passphrase: os.Getenv("PIV_PKI_PASSPHRASE"),
			})
			if err != nil {
				return err
			}
			if outKey != "" {
				p := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: resp.GetPrivateKeyPkcs8Der()})
				if err := os.WriteFile(outKey, p, 0o600); err != nil {
					clear(p)
					return err
				}
				clear(p)
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Wrote private key (PKCS#8) to %s\n", outKey)
			}
			if outCert != "" {
				p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: resp.GetCertDer()})
				if err := os.WriteFile(outCert, p, 0o644); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Wrote certificate to %s\n", outCert)
			}
			if installCert {
				v, err := strconv.ParseUint(strings.TrimPrefix(slotStr, "0x"), 16, 8)
				if err != nil {
					return clierr.Usage("invalid --slot %q", slotStr)
				}
				cert, err := x509.ParseCertificate(resp.GetCertDer())
				if err != nil {
					return err
				}
				adminHex, err := a.secret("PIV_ADMIN_KEY", "PIV Administration Key (hex): ")
				if err != nil {
					return err
				}
				defer clear(adminHex)
				adminKey, err := hex.DecodeString(strings.TrimSpace(string(adminHex)))
				if err != nil {
					return clierr.Usage("PIV_ADMIN_KEY must be hex")
				}
				defer clear(adminKey)
				var alg piv.Algorithm
				if adminAlgStr != "" {
					alg = administrationAlgorithms[strings.ToLower(adminAlgStr)]
				}
				if err := a.withCard(cmd.Context(), func(_ pcsc.Reader, card *piv.Card) error {
					if err := authenticateAdmin(cmd.Context(), card, adminKey, alg); err != nil {
						return err
					}
					return card.PutCertificate(cmd.Context(), piv.Slot(byte(v)), cert)
				}); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Installed certificate %s into slot %s\n", resp.GetCertSerial(), slotStr)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&keyID, "key-id", "", "escrowed key ID")
	cmd.Flags().StringVar(&outKey, "out-key", "", "write recovered PKCS#8 private key PEM (mode 0600)")
	cmd.Flags().StringVar(&outCert, "out-cert", "", "write certificate PEM")
	cmd.Flags().StringVar(&slotStr, "slot", "82", "retired slot hex (82..95) when --install-cert is set")
	cmd.Flags().BoolVar(&installCert, "install-cert", false, "write certificate to --slot on the inserted PIV card")
	cmd.Flags().StringVar(&adminAlgStr, "admin-algorithm", "", "admin key algorithm")
	return cmd
}

func (a *App) rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "root",
		Short: "offline air-gapped Root CA helpers",
	}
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
			now := time.Now().UTC()
			tmpl, err := cfg.RootTemplate("root", now)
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
			if err := os.WriteFile(outCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o644); err != nil {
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
			if err := os.WriteFile(signedOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o644); err != nil {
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

	root.AddCommand(initC, signC)
	return root
}

func (a *App) statusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "show remote piv-pki-server status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			ac := pivpkiv1connect.NewAuthServiceClient(cc)
			st, err := ac.Status(cmd.Context(), &v1.Empty{})
			if err != nil {
				return err
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Row("Admin configured", strconv.FormatBool(st.GetAdminConfigured()))
			s.Row("Authenticated", strconv.FormatBool(st.GetAuthenticated()))
			if st.GetSubject() != "" {
				s.Row("Subject", st.GetSubject())
			}
			s.Row("PKI initialized", strconv.FormatBool(st.GetPkiInitialized()))
			s.Row("PKI unlocked", strconv.FormatBool(st.GetPkiUnlocked()))
			return s.Flush()
		},
	}
}

func (a *App) cardCmd() *cobra.Command {
	c := &cobra.Command{Use: "card", Short: "manage cards on piv-pki-server"}
	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "list cards",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cc, err := a.rpcClient(true)
			if err != nil {
				return err
			}
			resp, err := pivpkiv1connect.NewCardServiceClient(cc).ListCards(cmd.Context(), &v1.ListCardsRequest{})
			if err != nil {
				return err
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Header("UUID", "Cardholder", "Label", "Status", "Expires")
			for _, card := range resp.GetCards() {
				s.Row(card.GetCardUuid(), card.GetCardholderName(), card.GetLabel(), card.GetStatus(), card.GetExpiresAt())
			}
			return s.Flush()
		},
	})
	return c
}

func parseCLISlot(s string) (piv.Slot, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "9a":
		return piv.SlotAuthentication, nil
	case "9c":
		return piv.SlotSignature, nil
	case "9d":
		return piv.SlotKeyManagement, nil
	case "9e":
		return piv.SlotCardAuthentication, nil
	default:
		return 0, clierr.Usage("unsupported slot %q", s)
	}
}

func pivAlgorithmFromString(s string) piv.Algorithm {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "p384", "eccp384":
		return piv.ECCP384
	case "rsa2048":
		return piv.RSA2048
	case "rsa3072":
		return piv.RSA3072
	default:
		return piv.ECCP256
	}
}
