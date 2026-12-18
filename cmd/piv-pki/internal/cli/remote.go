package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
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
	"github.com/spf13/cobra"

	pki "github.com/smartcard-go/piv-pki"
	v1 "github.com/smartcard-go/piv-pki/gen/go/pivpki/v1" //nolint:revive // package name is pivpkiv1
	"github.com/smartcard-go/piv-pki/gen/go/pivpki/v1/pivpkiv1connect"
	"github.com/smartcard-go/piv-pki/internal/pkcs8"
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

func (a *App) runRemoteEnroll(ctx context.Context, cmd *cobra.Command, token string, maxObjSize int, adminAlgStr, outEscrow string) error {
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
		stdout, stderr := cmd.OutOrStdout(), cmd.ErrOrStderr()
		_, _ = fmt.Fprintf(stdout, "Using reader: %s\n", reader)
		if err := authenticateAdmin(ctx, card, adminKey, adminAlg); err != nil {
			return fmt.Errorf("authenticate admin: %w", err)
		}

		pubKeys, smSPKI, err := generateCardKeys(ctx, card, plan, keyAlg, stdout, stderr)
		if err != nil {
			return err
		}

		art, err := ec.SubmitPublicKeys(ctx, &v1.SubmitPublicKeysRequest{
			Token:         token,
			Keys:          pubKeys,
			SmSpkiDer:     smSPKI,
			MaxObjectSize: clampInt32(maxObjSize),
		})
		if err != nil {
			return fmt.Errorf("submit public keys: %w", err)
		}

		if err := writeIssuedSlots(ctx, card, art.GetSlots(), outEscrow, stdout, stderr); err != nil {
			return err
		}
		writtenTags, err := writeCardObjects(ctx, card, art, stdout, stderr)
		if err != nil {
			return err
		}
		return finalizeSecurityObject(ctx, card, ec, token, pinSrc, writtenTags, stdout)
	})
}

func clampInt32(v int) int32 {
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	if v < 0 {
		return 0
	}
	return int32(v)
}

func generateCardKeys(ctx context.Context, card *piv.Card, plan *v1.EnrollmentPlan, keyAlg piv.Algorithm, stdout, stderr io.Writer) ([]*v1.SlotPublicKey, []byte, error) {
	var pubKeys []*v1.SlotPublicKey
	for _, slotName := range plan.GetSlots() {
		sl, err := parseCLISlot(slotName)
		if err != nil {
			return nil, nil, err
		}
		if sl == piv.SlotKeyManagement && plan.GetEscrow_9D() {
			_, _ = fmt.Fprintf(stdout, "  slot %s: will be generated & escrowed by CA\n", slotName)
			continue
		}
		k, err := card.GenerateKey(ctx, sl, keyAlg)
		if err != nil {
			return nil, nil, fmt.Errorf("generate key in slot %s: %w", slotName, err)
		}
		spki, err := x509.MarshalPKIXPublicKey(k.Public())
		if err != nil {
			return nil, nil, err
		}
		pubKeys = append(pubKeys, &v1.SlotPublicKey{Slot: slotName, SpkiDer: spki})
		_, _ = fmt.Fprintf(stdout, "  slot %s: generated %s key\n", slotName, plan.GetKeyAlgorithm())
	}

	var smSPKI []byte
	if plan.GetIssueCvc() {
		smPub, err := card.GenerateSecureMessagingKey(ctx, piv.ECCP256)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "warning: generate SM key failed (skipping CVC): %v\n", err)
		} else if der, err := x509.MarshalPKIXPublicKey(smPub); err == nil {
			smSPKI = der
		}
	}
	return pubKeys, smSPKI, nil
}

func writeIssuedSlots(ctx context.Context, card *piv.Card, slots []*v1.IssuedSlot, outEscrow string, stdout, stderr io.Writer) error {
	for _, slArt := range slots {
		sl, err := parseCLISlot(slArt.GetSlot())
		if err != nil {
			return err
		}
		cert, err := x509.ParseCertificate(slArt.GetCertDer())
		if err != nil {
			return err
		}
		if err := handleEscrowedKey(slArt, outEscrow, stdout, stderr); err != nil {
			return err
		}
		if err := card.PutCertificate(ctx, sl, cert); err != nil {
			return fmt.Errorf("write cert to slot %s: %w", slArt.GetSlot(), err)
		}
		_, _ = fmt.Fprintf(stdout, "  slot %s: wrote certificate (serial %s)\n", slArt.GetSlot(), slArt.GetSerial())
	}
	return nil
}

func handleEscrowedKey(slArt *v1.IssuedSlot, outEscrow string, stdout, stderr io.Writer) error {
	if len(slArt.GetPrivateKeyPkcs8Der()) == 0 {
		return nil
	}
	if outEscrow == "" {
		_, _ = fmt.Fprintf(stderr, "note: slot %s was escrowed on the server; recover later with `piv-pki recover` (standard SP 800-73-5 omits private-key import)\n", slArt.GetSlot())
		return nil
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: slArt.GetPrivateKeyPkcs8Der()})
	defer clear(p)
	if err := os.WriteFile(outEscrow, p, 0o600); err != nil {
		return fmt.Errorf("write escrowed key: %w", err)
	}
	_, _ = fmt.Fprintf(stdout, "  slot %s: wrote escrowed PKCS#8 key to %s (import via vendor tool)\n", slArt.GetSlot(), outEscrow)
	return nil
}

func writeCardObjects(ctx context.Context, card *piv.Card, art *v1.IssuedArtifacts, stdout, stderr io.Writer) ([]tlv.Tag, error) {
	items := []struct {
		tag   tlv.Tag
		data  []byte
		label string
	}{
		{piv.ObjectCapability, art.GetCccDer(), "CCC"},
		{piv.ObjectCHUID, art.GetChuidDer(), "CHUID"},
		{piv.ObjectPrintedInformation, art.GetPrintedInfoDer(), "PrintedInformation"},
		{piv.ObjectFacialImage, art.GetFacialImageDer(), "FacialImage"},
		{piv.ObjectFingerprints, art.GetFingerprintsDer(), "Fingerprints"},
	}
	var writtenTags []tlv.Tag
	for _, it := range items {
		if len(it.data) == 0 {
			continue
		}
		if err := card.PutObject(ctx, it.tag, it.data); err != nil {
			return nil, fmt.Errorf("write %s (%X): %w", it.label, uint32(it.tag), err)
		}
		writtenTags = append(writtenTags, it.tag)
		_, _ = fmt.Fprintf(stdout, "  object %s: written (%d bytes)\n", it.label, len(it.data))
	}
	if len(art.GetDiscoveryDer()) > 0 {
		if err := card.PutObject(ctx, piv.ObjectDiscovery, art.GetDiscoveryDer()); err != nil && !errors.Is(err, iso7816.ErrSecurityNotSatisfied) {
			_, _ = fmt.Fprintf(stderr, "warning: write Discovery object: %v\n", err)
		}
	}
	if len(art.GetCvcDer()) > 0 {
		if cvcTag, ok := piv.SlotSecureMessaging.CertificateObject(); ok {
			if err := card.PutObject(ctx, cvcTag, art.GetCvcDer()); err != nil {
				_, _ = fmt.Fprintf(stderr, "warning: write CVC: %v\n", err)
			} else {
				_, _ = fmt.Fprintf(stdout, "  object CVC: written (%d bytes)\n", len(art.GetCvcDer()))
			}
		}
	}
	return writtenTags, nil
}

func finalizeSecurityObject(
	ctx context.Context,
	card *piv.Card,
	ec pivpkiv1connect.EnrollmentServiceClient,
	token string,
	pinSrc func(piv.Reference) ([]byte, error),
	writtenTags []tlv.Tag,
	stdout io.Writer,
) error {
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

	digests := make([]*v1.ObjectDigest, 0, len(writtenTags)+1)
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
	_, _ = fmt.Fprintf(stdout, "Enrollment complete! Card %s is now active.\n", done.GetCard().GetCardUuid())
	return nil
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
		err := card.AuthenticateAdministrator(ctx, a, key)
		if err == nil {
			return nil
		}
		last = err
	}
	return last
}

type recoverOpts struct {
	keyID       string
	outKey      string
	outCert     string
	slotStr     string
	installCert bool
	adminAlgStr string
}

func (a *App) recoverCmd() *cobra.Command {
	var opts recoverOpts
	cmd := &cobra.Command{
		Use:   "recover",
		Short: "recover an escrowed 9D key from piv-pki-server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runRecover(cmd, &opts)
		},
	}
	cmd.Flags().StringVar(&opts.keyID, "key-id", "", "escrowed key ID")
	cmd.Flags().StringVar(&opts.outKey, "out-key", "", "write recovered PKCS#8 private key PEM (mode 0600)")
	cmd.Flags().StringVar(&opts.outCert, "out-cert", "", "write certificate PEM")
	cmd.Flags().StringVar(&opts.slotStr, "slot", "82", "retired slot hex (82..95) when --install-cert is set")
	cmd.Flags().BoolVar(&opts.installCert, "install-cert", false, "write certificate to --slot on the inserted PIV card")
	cmd.Flags().StringVar(&opts.adminAlgStr, "admin-algorithm", "", "admin key algorithm")
	return cmd
}

func (a *App) runRecover(cmd *cobra.Command, opts *recoverOpts) error {
	if opts.keyID == "" {
		return clierr.Usage("--key-id is required")
	}
	cc, err := a.rpcClient(true)
	if err != nil {
		return err
	}
	ec := pivpkiv1connect.NewEnrollmentServiceClient(cc)
	resp, err := ec.RecoverKey(cmd.Context(), &v1.RecoverKeyRequest{
		KeyId:      opts.keyID,
		Passphrase: os.Getenv("PIV_PKI_PASSPHRASE"),
	})
	if err != nil {
		return err
	}
	if opts.outKey != "" {
		p := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: resp.GetPrivateKeyPkcs8Der()})
		err := os.WriteFile(opts.outKey, p, 0o600)
		clear(p)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Wrote private key (PKCS#8) to %s\n", opts.outKey)
	}
	if opts.outCert != "" {
		p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: resp.GetCertDer()})
		if err := os.WriteFile(opts.outCert, p, 0o644); err != nil { //nolint:gosec // public certificate PEM
			return err
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Wrote certificate to %s\n", opts.outCert)
	}
	if opts.installCert {
		return a.installRecoveredCert(cmd, opts.slotStr, opts.adminAlgStr, resp.GetCertDer(), resp.GetCertSerial())
	}
	return nil
}

func (a *App) installRecoveredCert(cmd *cobra.Command, slotStr, adminAlgStr string, certDER []byte, serial string) error {
	v, err := strconv.ParseUint(strings.TrimPrefix(slotStr, "0x"), 16, 8)
	if err != nil {
		return clierr.Usage("invalid --slot %q", slotStr)
	}
	cert, err := x509.ParseCertificate(certDER)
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
	slot := piv.Slot(byte(v))
	var onCard int
	if err := a.withCard(cmd.Context(), func(_ pcsc.Reader, card *piv.Card) error {
		if err := authenticateAdmin(cmd.Context(), card, adminKey, alg); err != nil {
			return err
		}
		if err := card.PutCertificate(cmd.Context(), slot, cert); err != nil {
			return err
		}
		var err error
		onCard, err = updateKeyHistory(cmd.Context(), card, slot)
		return err
	}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Installed certificate %s into slot %s\n", serial, slotStr)
	if onCard > 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Updated Key History Object (5FC10C): %d on-card retired certificate(s)\n", onCard)
	}
	return nil
}

// updateKeyHistory updates the PIV Key History Object (5FC10C) when a
// certificate is installed in a retired key management slot (0x82..0x95).
func updateKeyHistory(ctx context.Context, card *piv.Card, slot piv.Slot) (int, error) {
	if slot < 0x82 || slot > 0x95 {
		return 0, nil
	}
	kh, err := card.Get[piv.KeyHistory](ctx)
	if err != nil {
		if !errors.Is(err, piv.ErrNotFound) {
			return 0, fmt.Errorf("read Key History Object: %w", err)
		}
		kh = &piv.KeyHistory{}
	}
	needed := int(slot) - 0x82 + 1
	if needed > kh.OnCardCerts {
		kh.OnCardCerts = needed
	}
	if kh.OnCardCerts+kh.OffCardCerts > 20 {
		kh.OffCardCerts = 20 - kh.OnCardCerts
		if kh.OffCardCerts == 0 {
			kh.OffCardCertURL = ""
		}
	}
	raw, err := kh.MarshalBinary()
	if err != nil {
		return 0, fmt.Errorf("encode Key History Object: %w", err)
	}
	if err := card.PutObject(ctx, piv.ObjectKeyHistory, raw); err != nil {
		return 0, fmt.Errorf("write Key History Object: %w", err)
	}
	return kh.OnCardCerts, nil
}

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
