package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg" // a photograph in JPEG
	_ "image/png"  // or PNG
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/spf13/cobra"

	_ "github.com/smartcard-go/jpeg2000" // or JPEG 2000

	pki "github.com/smartcard-go/piv-pki"
)

var administrationAlgorithms = map[string]piv.Algorithm{
	"3des": piv.TripleDES, "aes128": piv.AES128, "aes192": piv.AES192, "aes256": piv.AES256,
}

type enrollFlags struct {
	cardholder       string
	resume           string
	facialImage      string
	facialFormat     string
	fingerprints     string
	testFingerprints bool
	maxObjectSize    int
	reader           string
	adminAlgorithm   string
}

func (a *App) enrollCmd() *cobra.Command {
	var f enrollFlags
	cmd := &cobra.Command{
		Use:   "enroll",
		Short: "personalize a card for a cardholder: keys, certificates and the signed objects",
		Long: "The card's four keys are generated on it, proven held by it and certified; then its Card " +
			"Capability Container, CHUID, Printed Information, facial image and fingerprints are written, signed " +
			"with the content signing key, and the Security Object over them. The PIN, the PUK and the PIV Card " +
			"Application Administration Key are left as they are: they are the card's owner's.\n\n" +
			"An enrollment that stops, a card pulled out or refusing an object, resumes with --resume and the Card " +
			"UUID it printed, on the same card. A card that holds less than SP 800-73-5's containers, as a YubiKey " +
			"holds 3,052 bytes of an object, is given a smaller facial image each time it refuses one; " +
			"--max-object-size says so at once.\n\n" +
			"The Administration Key is PIV_ADMIN_KEY in hex, and the PIN PIV_PIN, or asked for.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runEnroll(cmd, &f)
		},
	}
	cmd.Flags().StringVar(&f.cardholder, "cardholder", "", "the cardholder, a JSON file: name, email, upn, fascn, expiry, printed")
	cmd.Flags().StringVar(&f.resume, "resume", "", "resume the enrollment of the card whose Card UUID this is")
	cmd.Flags().StringVar(&f.facialImage, "facial-image", "", "the cardholder's photograph, a JPEG, PNG or JPEG 2000 file")
	cmd.Flags().StringVar(&f.facialFormat, "facial-format", pki.FacialJPEG2000.String(), "store the photograph on the card as format: "+strings.Join(pki.FacialFormatStrings(), " or "))
	cmd.Flags().StringVar(&f.fingerprints, "fingerprints", "", "the cardholder's fingerprint minutiae, an INCITS 378 file")
	cmd.Flags().BoolVar(&f.testFingerprints, "test-fingerprints", false, "made-up fingerprint minutiae, which match no one: for test cards")
	cmd.Flags().IntVar(&f.maxObjectSize, "max-object-size", 0, "the most bytes the card holds of one object: 3052 for a YubiKey")
	cmd.Flags().StringVar(&f.reader, "reader", "", "the reader whose name holds this; the only one with a card by default")
	cmd.Flags().StringVar(&f.adminAlgorithm, "admin-algorithm", "", "the Administration Key's algorithm: 3des, aes128, aes192, aes256; by default, the one its length says")
	return cmd
}

func (a *App) runEnroll(cmd *cobra.Command, f *enrollFlags) error {
	ctx := cmd.Context()
	p, cleanupPass, err := a.open()
	if err != nil {
		return err
	}
	defer cleanupPass()
	e, cleanupEnroll, err := a.buildEnrollment(cmd, p, f)
	if err != nil {
		return err
	}
	defer cleanupEnroll()
	reader, err := pickReader(ctx, f.reader)
	if err != nil {
		return err
	}
	conn, err := reader.Connect(ctx, pcsc.WithEndDisposition(pcsc.Reset), pcsc.WithCloseDisposition(pcsc.Reset)) // the PIN verified ends with the enrollment
	if err != nil {
		return fmt.Errorf("%s: %w", reader, err)
	}
	var out *pki.Enrolled
	ran := false
	_, err = piv.Do(ctx, conn, func(card *piv.Card) (struct{}, error) {
		ran = true
		var eerr error
		out, eerr = p.Enroll(ctx, card, e)
		return struct{}{}, eerr
	})
	if err != nil && !ran {
		err = fmt.Errorf("%s: no PIV card: %w", reader, err)
	}
	err = errors.Join(err, conn.Close())
	report(a.Out, reader, e, out)
	if err != nil {
		if out != nil && out.Journal != nil && !out.Journal.Finished {
			return fmt.Errorf("%w\n\nThe enrollment stopped. Resume it on the same card with:\n  piv-pki enroll --resume %s%s",
				err, out.Journal.Cardholder.CardUUID, resumeFlags(cmd))
		}
		return err
	}
	return nil
}

func (a *App) buildEnrollment(cmd *cobra.Command, p *pki.PKI, f *enrollFlags) (*pki.Enrollment, func(), error) {
	pinFn, cleanupPIN := a.pinSource()
	e := &pki.Enrollment{MaxObjectSize: f.maxObjectSize, PIN: pinFn}
	cleanup := func() {
		clear(e.AdministrationKey)
		cleanupPIN()
	}
	format, err := pki.FacialFormatString(f.facialFormat)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("--facial-format: %w", err)
	}
	e.FacialFormat = format
	hasCardholder := cmd.Flags().Changed("cardholder")
	hasResume := cmd.Flags().Changed("resume")
	switch {
	case hasCardholder == hasResume:
		cleanup()
		return nil, nil, errors.New("either --cardholder, for a new card, or --resume, for a card whose enrollment stopped")
	case hasCardholder:
		b, err := os.ReadFile(f.cardholder)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		var cf pki.CardholderFile
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(&cf); err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("%s: %w", f.cardholder, err)
		}
		c := p.Config()
		if e.Cardholder, err = c.NewCardholder(&cf, time.Now()); err != nil {
			cleanup()
			return nil, nil, err
		}
	default:
		id, err := uuid.Parse(f.resume)
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("--resume: %w", err)
		}
		j, err := p.Journal(id.String())
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("--resume: no enrollment of %s to resume: %w", id, err)
		}
		e.Cardholder = j.Cardholder
	}
	if f.facialImage != "" {
		file, err := os.Open(f.facialImage)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		defer file.Close()
		if e.FacialImage, _, err = image.Decode(file); err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("%s: %w", f.facialImage, err)
		}
	}
	switch {
	case cmd.Flags().Changed("fingerprints") && f.testFingerprints:
		cleanup()
		return nil, nil, errors.New("--fingerprints or --test-fingerprints, not both")
	case cmd.Flags().Changed("fingerprints"):
		b, err := os.ReadFile(f.fingerprints)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		e.Fingerprints = b
	case f.testFingerprints:
		b, err := pki.SyntheticFingerprints()
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		e.Fingerprints = b
	}
	key, err := a.secret("PIV_ADMIN_KEY", "PIV Card Application Administration Key, in hex: ")
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	defer clear(key)
	if e.AdministrationKey, err = hex.DecodeString(strings.TrimSpace(string(key))); err != nil {
		cleanup()
		return nil, nil, errors.New("the Administration Key is not hex")
	}
	if f.adminAlgorithm != "" {
		alg, ok := administrationAlgorithms[f.adminAlgorithm]
		if !ok {
			cleanup()
			return nil, nil, fmt.Errorf("--admin-algorithm %q: not 3des, aes128, aes192 or aes256", f.adminAlgorithm)
		}
		e.AdministrationAlgorithm = alg
	}
	return e, cleanup, nil
}

func resumeFlags(cmd *cobra.Command) string {
	var b strings.Builder
	for _, name := range []string{"facial-image", "facial-format", "fingerprints", "max-object-size", "reader", "admin-algorithm"} {
		if fl := cmd.Flags().Lookup(name); fl != nil && fl.Changed {
			fmt.Fprintf(&b, " --%s %s", name, fl.Value.String())
		}
	}
	if fl := cmd.Flags().Lookup("test-fingerprints"); fl != nil && fl.Changed && fl.Value.String() == "true" {
		b.WriteString(" --test-fingerprints")
	}
	return b.String()
}

func pickReader(ctx context.Context, name string) (pcsc.Reader, error) {
	readers, err := pcsc.ReadersContext(ctx)
	if errors.Is(err, pcsc.ErrNoReadersAvailable) {
		return "", errors.New("no reader is attached")
	}
	if err != nil {
		return "", err
	}
	if name != "" {
		readers = slices.DeleteFunc(readers, func(r pcsc.Reader) bool { return !strings.Contains(string(r), name) })
	}
	switch len(readers) {
	case 0:
		return "", fmt.Errorf("no reader's name holds %q", name)
	case 1:
		return readers[0], nil
	}
	names := make([]string, len(readers))
	for i, r := range readers {
		names[i] = string(r)
	}
	return "", fmt.Errorf("%d readers: name one with --reader: %s", len(readers), strings.Join(names, "; "))
}

func report(w io.Writer, reader pcsc.Reader, e *pki.Enrollment, out *pki.Enrolled) {
	if out == nil || out.Journal == nil {
		return
	}
	h := out.Journal.Cardholder
	_, _ = fmt.Fprintf(w, "Card in %s, for %s:\n", reader, h.Name)
	line := func(label, value string) {
		if value != "" {
			_, _ = fmt.Fprintf(w, "  %-16s %s\n", label, value)
		}
	}
	line("Email", h.Email)
	line("UPN", h.UPN)
	line("Card UUID", h.CardUUID.String())
	line("Cardholder UUID", h.CardholderUUID.String())
	line("FASC-N", h.FASCN.String())
	line("Expires", h.Expiry.Format(time.DateOnly))
	if pi := h.Printed; pi != nil {
		line("Printed", strings.Join(slices.DeleteFunc([]string{
			pi.Name, pi.EmployeeAffiliation, pi.AgencyCardSerialNumber,
			pi.IssuerIdentification, pi.OrganizationAffiliation1, pi.OrganizationAffiliation2,
		}, func(s string) bool { return s == "" }), ", "))
	}
	for _, k := range slices.Sorted(maps.Keys(out.Journal.Certificates)) {
		line(strings.ToUpper(k)+" certificate", "serial "+out.Journal.Certificates[k])
	}
	if f := out.FacialImage; f.Bytes > 0 {
		_, _ = fmt.Fprintf(w, "  Facial image     %dx%d, %s quality %d, %d bytes\n", f.Width, f.Height, f.Format, f.Quality, f.Bytes)
	}
	_, _ = fmt.Fprintf(w, "  Steps done       %s\n", strings.Join(out.Journal.Done, ", "))
	for _, warning := range out.Warnings {
		_, _ = fmt.Fprintf(w, "Warning: %s.\n", warning)
	}
	if e.Cardholder != nil && out.Journal.Finished {
		_, _ = fmt.Fprintf(w, "Enrolled. Keep the Cardholder UUID for %s's next card: cardholder_uuid in the cardholder file.\n", h.Name)
	}
}
