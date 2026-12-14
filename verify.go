package pki

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/smartcard-go/piv"
)

// Check is one thing Verify checked of a card.
type Check struct {
	Name   string      `json:"name"`
	Status CheckStatus `json:"status"`
	Detail string      `json:"detail,omitempty"`
}

// Verification is what Verify found of a card.
type Verification struct {
	CardUUID string  `json:"card_uuid,omitempty"`
	Checks   []Check `json:"checks"`
}

// Failed reports whether a check failed.
func (v *Verification) Failed() bool {
	return slices.ContainsFunc(v.Checks, func(c Check) bool { return c.Status == CheckFail })
}

func (v *Verification) addf(name string, status CheckStatus, format string, args ...any) {
	v.Checks = append(v.Checks, Check{Name: name, Status: status, Detail: fmt.Sprintf(format, args...)})
}

// check adds a check that err decides: passed where it is nil.
func (v *Verification) check(name string, err error, passed string) {
	if err != nil {
		v.addf(name, CheckFail, "%v", err)
		return
	}
	v.addf(name, CheckPass, "%s", passed)
}

// Verify checks card against the PKI, as a relying party and its issuer
// would: the CHUID's signature; each certificate's chain, issuance, status
// in the record, profile and expiry against the card's; and that the card
// holds the card authentication key. Where pin gives the PIN, also the PIV
// authentication key, the Security Object and what it covers, and the
// signatures of the biometrics; else those are skipped. It reads the card
// only.
func (p *PKI) Verify(ctx context.Context, card *piv.Card, pin func(piv.Reference) ([]byte, error)) (*Verification, error) {
	opts, err := p.verifyOptions()
	if err != nil {
		return nil, err
	}
	v := &Verification{}
	chuid, err := card.CHUID(ctx)
	if err != nil {
		v.addf("chuid", CheckFail, "%v", err)
		return v, nil
	}
	v.CardUUID = chuid.CardUUID.String()
	signer, _, err := chuid.VerifySignature(opts)
	if err == nil {
		err = p.checkSignerStatus(signer, opts)
	}
	if err == nil {
		v.addf("chuid signature", CheckPass, "signed by %s", signer.Subject.CommonName)
	} else {
		v.addf("chuid signature", CheckFail, "%v", err)
	}
	if now := p.now(); !chuid.Expiry.After(now) {
		v.addf("chuid expiry", CheckFail, "the card expired on %s", chuid.Expiry.Format(time.DateOnly))
	} else {
		v.addf("chuid expiry", CheckPass, "expires on %s", chuid.Expiry.Format(time.DateOnly))
	}

	for _, slot := range enrolledSlots {
		p.verifySlot(ctx, card, slot, chuid, opts, v)
	}
	_, _, err = card.Authenticate(ctx, piv.SlotCardAuthentication, opts)
	v.check("9E PKI-CAK", err, "the card holds the card authentication key")

	if pin == nil {
		for _, name := range []string{"9A PKI-AUTH", "security object", "facial image", "fingerprints", "printed information"} {
			v.addf(name, CheckSkip, "the PIN guards it")
		}
		return v, nil
	}
	card.SetPINPrompt(func(_ context.Context, ref piv.Reference) ([]byte, error) { return pin(ref) })
	_, _, err = card.Authenticate(ctx, piv.SlotAuthentication, opts)
	v.check("9A PKI-AUTH", err, "the card holds the PIV authentication key")
	p.verifyObjects(ctx, card, chuid, pin, opts, v)
	return v, nil
}

// verifyOptions are the PKI's trust: its roots, and its issuing CAs as
// intermediates.
func (p *PKI) verifyOptions() (x509.VerifyOptions, error) {
	as, err := p.Authorities()
	if err != nil {
		return x509.VerifyOptions{}, err
	}
	opts := x509.VerifyOptions{
		Roots:         x509.NewCertPool(),
		Intermediates: x509.NewCertPool(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime:   p.now(),
	}
	for _, a := range as {
		switch a.Role {
		case RoleRoot:
			opts.Roots.AddCert(a.Certificate)
		case RoleIssuing:
			opts.Intermediates.AddCert(a.Certificate)
		case RoleContentSigning, RoleOCSPResponder:
		}
	}
	return opts, nil
}

// verifySlot checks the certificate in slot: its chain, that the PKI issued
// it and has not revoked it, its profile, and that it does not outlive the
// card.
func (p *PKI) verifySlot(ctx context.Context, card *piv.Card, slot piv.Slot, chuid *piv.CHUID, opts x509.VerifyOptions, v *Verification) {
	name := fmt.Sprintf("%02X", byte(slot))
	cert, err := card.Certificate(ctx, slot)
	if err != nil {
		status := CheckFail
		if slot == piv.SlotSignature || slot == piv.SlotKeyManagement {
			status = CheckWarn // FIPS 201-3 has them where the holder has an email account
		}
		v.addf(name+" certificate", status, "%v", err)
		return
	}
	chains, err := cert.Verify(opts)
	if err == nil {
		err = p.checkChainRevocation(chains)
	}
	v.check(name+" chain", err, "chains to the PKI's root")

	switch r, err := p.Record(serialHex(cert.SerialNumber)); {
	case err != nil:
		v.addf(name+" issuance", CheckFail, "%v", err)
	case r.Revoked != nil:
		v.addf(name+" status", CheckFail, "revoked on %s: %s", r.Revoked.Time.Format(time.DateOnly), r.Revoked.Reason)
	case r.CardUUID != chuid.CardUUID.String():
		v.addf(name+" issuance", CheckFail, "issued for card %s, not this one", r.CardUUID)
	case r.Kind != slotKind(slot):
		v.addf(name+" issuance", CheckFail, "issued for slot %s, not %s", r.Kind, slotKind(slot))
	case !recordCertMatches(&r, cert):
		v.addf(name+" issuance", CheckFail, "certificate does not match issued record")
	default:
		v.addf(name+" status", CheckPass, "issued by %s, not revoked", r.Issuer)
	}

	if problems := p.config.checkProfile(slot, cert, chuid); len(problems) > 0 {
		v.addf(name+" profile", CheckFail, "%s", errors.Join(problems...))
	} else {
		v.addf(name+" profile", CheckPass, "as FIPS 201-3 has the slot's")
	}
	if cert.NotAfter.After(chuid.Expiry.AddDate(0, 0, 1)) {
		v.addf(name+" expiry", CheckFail, "expires on %s, after the card does", cert.NotAfter.Format(time.DateOnly))
	}
}

// checkSignerStatus verifies that a content-signing certificate and every
// intermediate CA in its chain are recorded by the PKI and not revoked.
func (p *PKI) checkSignerStatus(signer *x509.Certificate, opts x509.VerifyOptions) error {
	r, err := p.Record(serialHex(signer.SerialNumber))
	if err != nil {
		return fmt.Errorf("content signer %s: %w", signer.Subject.CommonName, err)
	}
	if r.Revoked != nil {
		return fmt.Errorf("content signer %s revoked on %s: %s", signer.Subject.CommonName, r.Revoked.Time.Format(time.DateOnly), r.Revoked.Reason)
	}
	if !recordCertMatches(&r, signer) {
		return fmt.Errorf("content signer %s does not match issued record", signer.Subject.CommonName)
	}
	chains, err := signer.Verify(opts)
	if err != nil {
		return err
	}
	return p.checkChainRevocation(chains)
}

// checkChainRevocation checks that at least one verified chain has no revoked
// intermediate CAs.
func (p *PKI) checkChainRevocation(chains [][]*x509.Certificate) error {
	var lastErr error
	for _, chain := range chains {
		var chainErr error
		// Intermediate CAs sit strictly between leaf (0) and root (len-1).
		for i := 1; i < len(chain)-1; i++ {
			ca := chain[i]
			r, err := p.Record(serialHex(ca.SerialNumber))
			if err != nil {
				chainErr = fmt.Errorf("issuing CA %s: %w", ca.Subject.CommonName, err)
				break
			}
			if r.Revoked != nil {
				chainErr = fmt.Errorf("issuing CA %s revoked on %s: %s", ca.Subject.CommonName, r.Revoked.Time.Format(time.DateOnly), r.Revoked.Reason)
				break
			}
		}
		if chainErr == nil {
			return nil
		}
		lastErr = chainErr
	}
	return lastErr
}

func recordCertMatches(r *Record, cert *x509.Certificate) bool {
	blk, _ := pem.Decode([]byte(r.Certificate))
	return blk != nil && bytes.Equal(blk.Bytes, cert.Raw)
}

// checkProfile is what is wrong with cert, the certificate in slot of the
// card of chuid, against the slot's profile.
func (c *Config) checkProfile(slot piv.Slot, cert *x509.Certificate, chuid *piv.CHUID) []error {
	var errs []error
	want := map[piv.Slot]x509.KeyUsage{
		piv.SlotAuthentication:     x509.KeyUsageDigitalSignature,
		piv.SlotSignature:          x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		piv.SlotCardAuthentication: x509.KeyUsageDigitalSignature,
	}[slot]
	policy := map[piv.Slot]x509.OID{
		piv.SlotAuthentication:     c.Policies.Authentication,
		piv.SlotSignature:          c.Policies.Hardware,
		piv.SlotKeyManagement:      c.Policies.Hardware,
		piv.SlotCardAuthentication: c.Policies.CardAuth,
	}[slot]
	if slot == piv.SlotKeyManagement {
		switch cert.PublicKey.(type) {
		case *rsa.PublicKey:
			want = x509.KeyUsageKeyEncipherment
		case *ecdsa.PublicKey:
			want = x509.KeyUsageKeyAgreement
		}
	}
	if cert.KeyUsage != want {
		errs = append(errs, fmt.Errorf("key usage %v, not %v", cert.KeyUsage, want))
	}
	if !slices.ContainsFunc(cert.Policies, policy.Equal) {
		errs = append(errs, fmt.Errorf("no policy %v", policy))
	}
	if slot == piv.SlotAuthentication || slot == piv.SlotCardAuthentication {
		if fascn, err := subjectAltFASCN(cert); err != nil || !bytes.Equal(fascn, chuid.FASCN) {
			errs = append(errs, errors.New("its FASC-N is not the CHUID's"))
		}
		if !slices.ContainsFunc(cert.URIs, func(u *url.URL) bool { return u.String() == "urn:uuid:"+chuid.CardUUID.String() }) {
			errs = append(errs, errors.New("it names no Card UUID of the CHUID's"))
		}
	}
	if slot == piv.SlotCardAuthentication {
		if !slices.ContainsFunc(cert.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidExtKeyUsage) && e.Critical }) ||
			!slices.ContainsFunc(cert.UnknownExtKeyUsage, piv.OIDCardAuth.Equal) {
			errs = append(errs, errors.New("no critical id-PIV-cardAuth"))
		}
		if cert.Subject.CommonName != "" || len(cert.EmailAddresses) > 0 {
			errs = append(errs, errors.New("it names the holder, which a key that needs no PIN must not"))
		}
	}
	return errs
}

// verifyObjects checks, with the PIN, the Security Object and what it
// covers, the biometrics' signatures, and the Printed Information.
func (p *PKI) verifyObjects(ctx context.Context, card *piv.Card, chuid *piv.CHUID, pin func(piv.Reference) ([]byte, error), opts x509.VerifyOptions, v *Verification) {
	ref, err := card.PrimaryPIN(ctx)
	if err == nil {
		var b []byte
		if b, err = pin(ref); err == nil {
			err = card.VerifyPIN(ctx, ref, b)
			clear(b)
		}
	}
	if err != nil {
		v.addf("pin", CheckFail, "%v", err)
		return
	}
	covered, err := card.VerifySecurityObject(ctx, opts)
	if err != nil {
		v.addf("security object", CheckFail, "%v", err)
	} else {
		var missing []string
		for tag, name := range map[tlv.Tag]string{piv.ObjectCHUID: "CHUID", piv.ObjectCapability: "CCC", piv.ObjectFacialImage: "facial image", piv.ObjectFingerprints: "fingerprints"} {
			if !slices.Contains(covered, tag) {
				missing = append(missing, name)
			}
		}
		slices.Sort(missing)
		if len(missing) > 0 {
			v.addf("security object", CheckFail, "it does not cover the mandatory %v", missing)
		} else {
			v.addf("security object", CheckPass, "covers %d objects, the mandatory ones among them", len(covered))
		}
	}
	face, err := card.Get[piv.FacialImage](ctx)
	if err == nil {
		var signer *x509.Certificate
		if signer, err = face.VerifySignature(*chuid, opts); err == nil {
			err = p.checkSignerStatus(signer, opts)
		}
	}
	v.check("facial image", err, "signed, and bound to the card")
	fp, err := card.Get[piv.Fingerprints](ctx)
	if err == nil {
		var signer *x509.Certificate
		if signer, err = fp.VerifySignature(*chuid, opts); err == nil {
			err = p.checkSignerStatus(signer, opts)
		}
	}
	v.check("fingerprints", err, "signed, and bound to the card")
	switch printed, err := card.Get[piv.PrintedInformation](ctx); {
	case errors.Is(err, iso7816.ErrFileNotFound):
		v.addf("printed information", CheckSkip, "the card has none")
	case err != nil:
		v.addf("printed information", CheckFail, "%v", err)
	case !printed.Expiry.Equal(chuid.Expiry):
		v.addf("printed information", CheckWarn, "prints an expiry of %s, and the card expires on %s", printed.Expiry.Format(time.DateOnly), chuid.Expiry.Format(time.DateOnly))
	default:
		v.addf("printed information", CheckPass, "for %s", printed.Name)
	}
}

// subjectAltFASCN is the FASC-N a certificate's subject alternative name
// holds, as a pivFASC-N otherName.
func subjectAltFASCN(cert *x509.Certificate) ([]byte, error) {
	for _, e := range cert.Extensions {
		if !e.Id.Equal(oidSubjectAltName) {
			continue
		}
		var names []asn1.RawValue
		if _, err := asn1.Unmarshal(e.Value, &names); err != nil {
			return nil, err
		}
		for _, n := range names {
			if n.Class != asn1.ClassContextSpecific || n.Tag != 0 {
				continue
			}
			var other struct {
				ID    asn1.ObjectIdentifier
				Value asn1.RawValue `asn1:"explicit,tag:0"`
			}
			if _, err := asn1.UnmarshalWithParams(n.FullBytes, &other, "tag:0"); err != nil {
				return nil, err
			}
			if other.ID.Equal(piv.OIDFASCN) {
				var fascn []byte
				_, err := asn1.Unmarshal(other.Value.Bytes, &fascn)
				return fascn, err
			}
		}
	}
	return nil, errors.New("no FASC-N")
}
