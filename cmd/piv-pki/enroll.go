package main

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
	"github.com/urfave/cli/v3"

	_ "github.com/smartcard-go/jpeg2000" // or JPEG 2000

	pki "github.com/smartcard-go/piv-pki"
)

func enrollCommand() *cli.Command {
	return &cli.Command{
		Name:  "enroll",
		Usage: "personalize a card for a cardholder: keys, certificates and the signed objects",
		Description: "The card's four keys are generated on it, proven held by it and certified; then its Card " +
			"Capability Container, CHUID, Printed Information, facial image and fingerprints are written, signed " +
			"with the content signing key, and the Security Object over them. The PIN, the PUK and the PIV Card " +
			"Application Administration Key are left as they are: they are the card's owner's.\n\n" +
			"An enrollment that stops, a card pulled out or refusing an object, resumes with --resume and the Card " +
			"UUID it printed, on the same card. A card that holds less than SP 800-73-5's containers, as a YubiKey " +
			"holds 3,052 bytes of an object, is given a smaller facial image each time it refuses one; " +
			"--max-object-size says so at once.\n\n" +
			"The Administration Key is PIV_ADMIN_KEY in hex, and the PIN PIV_PIN, or asked for.",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "cardholder", Usage: "the cardholder, a JSON `FILE`: name, email, upn, fascn, expiry, printed"},
			&cli.StringFlag{Name: "resume", Usage: "resume the enrollment of the card whose Card `UUID` this is"},
			&cli.StringFlag{Name: "facial-image", Usage: "the cardholder's photograph, a JPEG, PNG or JPEG 2000 `FILE`"},
			&cli.StringFlag{Name: "facial-format", Value: pki.FacialJPEG2000.String(), Usage: "store the photograph on the card as `FORMAT`: " + strings.Join(pki.FacialFormatStrings(), " or ")},
			&cli.StringFlag{Name: "fingerprints", Usage: "the cardholder's fingerprint minutiae, an INCITS 378 `FILE`"},
			&cli.BoolFlag{Name: "test-fingerprints", Usage: "made-up fingerprint minutiae, which match no one: for test cards"},
			&cli.IntFlag{Name: "max-object-size", Usage: "the most `BYTES` the card holds of one object: 3052 for a YubiKey"},
			&cli.StringFlag{Name: "reader", Usage: "the reader whose `NAME` holds this; the only one with a card by default"},
			&cli.StringFlag{Name: "admin-algorithm", Usage: "the Administration Key's `ALGORITHM`: 3des, aes128, aes192, aes256; by default, the one its length says"},
		},
		Action: enroll,
	}
}

var administrationAlgorithms = map[string]piv.Algorithm{
	"3des": piv.TripleDES, "aes128": piv.AES128, "aes192": piv.AES192, "aes256": piv.AES256,
}

func enroll(ctx context.Context, cmd *cli.Command) error {
	p, cleanupPass, err := open(cmd)
	if err != nil {
		return err
	}
	defer cleanupPass()
	e, cleanupEnroll, err := enrollment(cmd, p)
	if err != nil {
		return err
	}
	defer cleanupEnroll()
	reader, err := pickReader(cmd.String("reader"))
	if err != nil {
		return err
	}
	conn, err := reader.Connect(ctx, pcsc.WithCloseDisposition(pcsc.Reset)) // the PIN verified ends with the enrollment
	if err != nil {
		return fmt.Errorf("%s: %w", reader, err)
	}
	// What was done is reported, and how to resume it, whether or not the
	// enrollment finished: Do keeps no result with an error.
	var out *pki.Enrolled
	_, err = conn.Do(ctx, func(tx *pcsc.Tx) (struct{}, error) {
		card, err := piv.Select(ctx, tx)
		if err != nil {
			return struct{}{}, fmt.Errorf("%s: no PIV card: %w", reader, err)
		}
		out, err = p.Enroll(ctx, card, e)
		return struct{}{}, err
	})
	err = errors.Join(err, conn.Close())
	report(cmd.Root().Writer, reader, e, out)
	if err != nil {
		if out != nil && out.Journal != nil && !out.Journal.Finished {
			return fmt.Errorf("%w\n\nThe enrollment stopped. Resume it on the same card with:\n  piv-pki enroll --resume %s%s",
				err, out.Journal.Cardholder.CardUUID, resumeFlags(cmd))
		}
		return err
	}
	return nil
}

// enrollment is the enrollment the command names: a new cardholder's, or one
// to resume, along with a cleanup callback that zeros the Administration Key
// and any cached PIN.
func enrollment(cmd *cli.Command, p *pki.PKI) (*pki.Enrollment, func(), error) {
	pinFn, cleanupPIN := pinSource(cmd)
	e := &pki.Enrollment{MaxObjectSize: cmd.Int("max-object-size"), PIN: pinFn}
	cleanup := func() {
		clear(e.AdministrationKey)
		cleanupPIN()
	}
	format, err := pki.FacialFormatString(cmd.String("facial-format"))
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("--facial-format: %w", err)
	}
	e.FacialFormat = format
	switch {
	case cmd.IsSet("cardholder") == cmd.IsSet("resume"):
		cleanup()
		return nil, nil, errors.New("either --cardholder, for a new card, or --resume, for a card whose enrollment stopped")
	case cmd.IsSet("cardholder"):
		b, err := os.ReadFile(cmd.String("cardholder"))
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		var f pki.CardholderFile
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(&f); err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("%s: %w", cmd.String("cardholder"), err)
		}
		c := p.Config()
		if e.Cardholder, err = c.NewCardholder(&f, time.Now()); err != nil {
			cleanup()
			return nil, nil, err
		}
	default:
		id, err := uuid.Parse(cmd.String("resume"))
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
	if path := cmd.String("facial-image"); path != "" {
		f, err := os.Open(path)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		defer f.Close()
		if e.FacialImage, _, err = image.Decode(f); err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	switch {
	case cmd.IsSet("fingerprints") && cmd.Bool("test-fingerprints"):
		cleanup()
		return nil, nil, errors.New("--fingerprints or --test-fingerprints, not both")
	case cmd.IsSet("fingerprints"):
		b, err := os.ReadFile(cmd.String("fingerprints"))
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		e.Fingerprints = b
	case cmd.Bool("test-fingerprints"):
		b, err := pki.SyntheticFingerprints()
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		e.Fingerprints = b
	}
	key, err := secret(cmd, "PIV_ADMIN_KEY", "PIV Card Application Administration Key, in hex: ")
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	defer clear(key)
	if e.AdministrationKey, err = hex.DecodeString(strings.TrimSpace(string(key))); err != nil {
		cleanup()
		return nil, nil, errors.New("the Administration Key is not hex")
	}
	if name := cmd.String("admin-algorithm"); name != "" {
		alg, ok := administrationAlgorithms[name]
		if !ok {
			cleanup()
			return nil, nil, fmt.Errorf("--admin-algorithm %q: not 3des, aes128, aes192 or aes256", name)
		}
		e.AdministrationAlgorithm = alg
	}
	return e, cleanup, nil
}

// resumeFlags are the flags a resumed enrollment wants again: what is not
// journaled.
func resumeFlags(cmd *cli.Command) string {
	var b strings.Builder
	for _, name := range []string{"facial-image", "facial-format", "fingerprints", "max-object-size", "reader", "admin-algorithm"} {
		if cmd.IsSet(name) {
			fmt.Fprintf(&b, " --%s %v", name, cmd.Value(name))
		}
	}
	if cmd.Bool("test-fingerprints") {
		b.WriteString(" --test-fingerprints")
	}
	return b.String()
}

// pickReader is the reader whose name holds name, or, where name is empty,
// the only one that holds a card.
func pickReader(name string) (pcsc.Reader, error) {
	readers, err := pcsc.Readers()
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

// pinSource is the card's PIN, PIV_PIN or asked for, once a run. Call the
// returned cleanup function to zero the cached PIN when done.
func pinSource(cmd *cli.Command) (func(piv.Reference) ([]byte, error), func()) {
	var kept []byte
	cleanup := func() {
		clear(kept)
		kept = nil
	}
	fn := func(ref piv.Reference) ([]byte, error) {
		if kept == nil {
			p, err := secret(cmd, "PIV_PIN", "The card's PIN ("+ref.String()+"): ")
			if err != nil {
				return nil, err
			}
			kept = p
		}
		return append([]byte(nil), kept...), nil
	}
	return fn, cleanup
}

// report writes what the enrollment did.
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
	// Every certificate the card holds, issued in this run or an earlier.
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
