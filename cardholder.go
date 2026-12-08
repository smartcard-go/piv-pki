package pki

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/smartcard-go/piv"
)

// CardholderFile is a cardholder as an enrollment's JSON file names them:
// what of a card is the holder's rather than the PKI's.
type CardholderFile struct {
	Name  string `json:"name"`
	Email string `json:"email,omitempty"`
	UPN   string `json:"upn,omitempty"`

	// FASCN is the FASC-N fields that name the card and its holder; the
	// agency and system codes are the PKI's.
	FASCN struct {
		CredentialNumber string `json:"credential_number,omitempty"` // 6 digits; PIV only
		CredentialSeries string `json:"credential_series,omitempty"` // 1 digit (CS), 0 by default
		CredentialIssue  string `json:"credential_issue,omitempty"`  // 1 digit (ICI), 1 by default
		PersonIdentifier string `json:"person_identifier,omitempty"` // 10 digits (PI), zeros by default
		OrgCategory      string `json:"org_category,omitempty"`      // 1 digit (OC): 1 federal, 2 state, 3 commercial, 4 foreign
		OrgIdentifier    string `json:"org_identifier,omitempty"`    // 4 digits (OI)
		Association      string `json:"association,omitempty"`       // 1 digit (POA): 1 employee, 2 civil, 3 executive staff, 4 uniformed service, 5 contractor, 6 affiliate, 7 beneficiary
	} `json:"fascn"`

	// CardUUID names the card; a new one by default.
	CardUUID string `json:"card_uuid,omitempty"`

	// CardholderUUID names the holder across their cards; a new one where
	// the holder has none yet, to be kept for their next card.
	CardholderUUID string `json:"cardholder_uuid,omitempty"`

	// Expiry is the card's expiry, YYYY-MM-DD; the PKI's card lifetime from
	// today by default.
	Expiry string `json:"expiry,omitempty"`

	// Printed is the Printed Information's fields, where they are not what
	// the PKI makes of the rest.
	Printed struct {
		EmployeeAffiliation      string `json:"employee_affiliation,omitempty"`
		AgencyCardSerialNumber   string `json:"agency_card_serial_number,omitempty"`
		IssuerIdentification     string `json:"issuer_identification,omitempty"`
		OrganizationAffiliation1 string `json:"organization_affiliation_1,omitempty"`
		OrganizationAffiliation2 string `json:"organization_affiliation_2,omitempty"`
	} `json:"printed"`
}

// affiliations are the Printed Information's employee affiliation, for each
// FASC-N person/organization association: what FIPS 201-3 §4.1.4.1 has the
// card print.
var affiliations = map[string]string{
	"1": "Employee",
	"2": "Civil",
	"3": "Executive Staff",
	"4": "Uniformed Service",
	"5": "Contractor",
	"6": "Affiliate",
	"7": "Beneficiary",
}

// NewCardholder is the cardholder f names, with the PKI's FASC-N codes and
// defaults: the Card UUID new, the Cardholder UUID new where f has none, and
// the expiry the PKI's card lifetime from now. A PIV card's FASC-N needs its
// credential number: none is made up.
func (c *Config) NewCardholder(f *CardholderFile, now time.Time) (*Cardholder, error) {
	if strings.TrimSpace(f.Name) == "" {
		return nil, errors.New("pki: the cardholder has no name")
	}
	h := &Cardholder{Name: f.Name, Email: f.Email, UPN: f.UPN}
	ff := f.FASCN
	h.FASCN = piv.FASCN{
		AgencyCode:       c.FASCN.AgencyCode,
		SystemCode:       c.FASCN.SystemCode,
		CredentialNumber: ff.CredentialNumber,
		CredentialSeries: or(ff.CredentialSeries, "0"),
		CredentialIssue:  or(ff.CredentialIssue, "1"),
		PersonIdentifier: or(ff.PersonIdentifier, "0000000000"),
		OrgCategory:      or(ff.OrgCategory, "0"),
		OrgIdentifier:    or(ff.OrgIdentifier, "0000"),
		Association:      or(ff.Association, "0"),
	}
	switch c.Profile {
	case ProfilePIVI:
		if ff.CredentialNumber != "" && ff.CredentialNumber != piviCredentialNumber {
			return nil, fmt.Errorf("pki: a PIV-I card's FASC-N credential number is %s, which names no card: the Card UUID does", piviCredentialNumber)
		}
		h.FASCN.CredentialNumber = piviCredentialNumber
	default:
		if ff.CredentialNumber == "" {
			return nil, errors.New("pki: a PIV card's FASC-N needs its credential number: fascn.credential_number")
		}
	}
	if _, err := h.FASCN.MarshalBinary(); err != nil {
		return nil, fmt.Errorf("pki: the FASC-N: %w", err)
	}

	var err error
	if h.CardUUID, err = uuidOr(f.CardUUID); err != nil {
		return nil, fmt.Errorf("pki: card_uuid: %w", err)
	}
	if h.CardholderUUID, err = uuidOr(f.CardholderUUID); err != nil {
		return nil, fmt.Errorf("pki: cardholder_uuid: %w", err)
	}

	if f.Expiry == "" {
		h.Expiry = startOfDay(now.AddDate(0, 0, c.Validity.Card))
	} else if h.Expiry, err = time.Parse(time.DateOnly, f.Expiry); err != nil {
		return nil, fmt.Errorf("pki: expiry %q: not YYYY-MM-DD", f.Expiry)
	}
	if !h.Expiry.After(now) {
		return nil, fmt.Errorf("pki: the card would expire on %s, already past", f.Expiry)
	}
	if h.Expiry.After(now.AddDate(6, 0, 0)) {
		return nil, fmt.Errorf("pki: the card would expire on %s: FIPS 201-3 has a card last at most six years", h.Expiry.Format(time.DateOnly))
	}

	p := f.Printed
	serial := h.FASCN.CredentialNumber
	if c.Profile == ProfilePIVI {
		serial = strings.ToUpper(strings.ReplaceAll(h.CardUUID.String(), "-", "")[:20])
	}
	h.Printed = &piv.PrintedInformation{
		Name:                     h.Name,
		EmployeeAffiliation:      or(p.EmployeeAffiliation, affiliations[h.FASCN.Association]),
		Expiry:                   h.Expiry,
		AgencyCardSerialNumber:   or(p.AgencyCardSerialNumber, serial),
		IssuerIdentification:     or(p.IssuerIdentification, truncate(c.Organization, 15)),
		OrganizationAffiliation1: or(p.OrganizationAffiliation1, truncate(c.Organization, 20)),
		OrganizationAffiliation2: p.OrganizationAffiliation2,
	}
	if _, err := h.Printed.MarshalBinary(); err != nil {
		return nil, fmt.Errorf("pki: the Printed Information: %w", err)
	}
	return h, nil
}

func or(s, otherwise string) string {
	if s != "" {
		return s
	}
	return otherwise
}

// truncate is s cut to at most n bytes, at a character's boundary.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8Start(s[n]) {
		n--
	}
	return strings.TrimSpace(s[:n])
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// uuidOr is the UUID s spells, or a new version 4 one where s is empty, as
// SP 800-73-5 part 1 §3.4 has a Card UUID be.
func uuidOr(s string) (uuid.UUID, error) {
	if s == "" {
		return uuid.NewV4(), nil
	}
	u, err := uuid.Parse(s)
	if err != nil {
		return uuid.UUID{}, err
	}
	if u == uuid.Nil() {
		return uuid.UUID{}, errors.New("the nil UUID names nothing")
	}
	return u, nil
}

// startOfDay is t's date, at midnight UTC: a card expires on a date.
func startOfDay(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}
