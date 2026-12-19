package pki

import (
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"uuid"
)

// Config is the PKI's configuration, pki.json: what every credential it
// issues is made of.
type Config struct {
	// Profile is PIV or PIV-I.
	Profile Profile `json:"profile"`

	// Organization and Country go in every subject the PKI names.
	Organization string `json:"organization"`
	Country      string `json:"country,omitempty"`

	// BaseURL is where the PKI publishes its CRLs and certificates, http
	// only: the CRL distribution point and authority information access
	// URLs of every certificate are under it. Empty, certificates name none.
	BaseURL string `json:"base_url,omitempty"`

	// Policies are the certificate policies the PKI asserts.
	Policies Policies `json:"policies"`

	// FASCN is the FASC-N fields every card of the PKI shares.
	FASCN FASCNCodes `json:"fascn"`

	// Validity is how long each kind of credential lasts, in days.
	Validity Validity `json:"validity"`

	// Algorithms are the keys the PKI generates.
	Algorithms Algorithms `json:"algorithms"`

	// IssuingCA and ContentSigning name the credentials that issue and sign
	// for new cards: of the authorities under ca/, the current ones.
	// OCSPResponders names each issuing CA's current OCSP responder.
	IssuingCA      string            `json:"issuing_ca"`
	ContentSigning string            `json:"content_signing"`
	OCSPResponders map[string]string `json:"ocsp_responders,omitempty"`
}

// Policies are a certificate policy for each kind of certificate the PKI
// issues, as FIPS 201-3 and the PIV-I profile give each its own.
type Policies struct {
	Authentication x509.OID `json:"authentication"`  // 9A, PIV authentication
	CardAuth       x509.OID `json:"card_auth"`       // 9E, card authentication
	Hardware       x509.OID `json:"hardware"`        // 9C and 9D, digital signature and key management
	ContentSigning x509.OID `json:"content_signing"` // the content signing certificate
}

// FASCNCodes are the FASC-N fields that name the issuer rather than the
// card: SP 800-87's Agency Code, and the agency's System Code.
type FASCNCodes struct {
	AgencyCode string `json:"agency_code"`
	SystemCode string `json:"system_code"`
}

// Validity is each credential's lifetime, in days. A credential never
// outlives the one that issued it, nor a card certificate its card.
type Validity struct {
	Root           int `json:"root_days"`
	IssuingCA      int `json:"issuing_ca_days"`
	ContentSigning int `json:"content_signing_days"`
	OCSPResponder  int `json:"ocsp_responder_days,omitempty"` // 90 where zero
	Card           int `json:"card_days"`
}

// Algorithms are the algorithms of the keys the PKI generates: its own, and
// the cards'.
type Algorithms struct {
	CA   Algorithm `json:"ca"`
	Card Algorithm `json:"card"`
}

// PIV-I cards carry a FASC-N whose Agency Code, System Code and Credential
// Number are all nines, the non-federal identifier, so that no relying party
// takes them for a federal card: the Card UUID names a PIV-I card instead.
const (
	piviAgencyCode       = "9999"
	piviSystemCode       = "9999"
	piviCredentialNumber = "999999"
)

// DefaultConfig is a configuration for organization: the PKI's own policies,
// under a new OID arc of its own (see NewPolicies), and the defaults of the
// standards, as FIPS 201-3 has a card last at most six years.
func DefaultConfig(profile Profile, organization string) Config {
	c := Config{
		Profile:      profile,
		Organization: organization,
		Policies:     NewPolicies(),
		Validity: Validity{
			Root:           20 * 365,
			IssuingCA:      10 * 365,
			ContentSigning: 7 * 365,
			OCSPResponder:  defaultOCSPResponderDays,
			Card:           6*365 - 1,
		},
		Algorithms: Algorithms{CA: ECCP384, Card: ECCP256},
	}
	if profile == ProfilePIVI {
		c.FASCN = FASCNCodes{AgencyCode: piviAgencyCode, SystemCode: piviSystemCode}
	}
	return c
}

// NewPolicies is policies under a new arc of the PKI's own: 2.25 and a
// random UUID as an integer, which ITU-T X.667 lets anyone name without
// registering it. The arc's children 1 to 4 are the PIV authentication,
// card authentication, hardware and content signing policies.
func NewPolicies() Policies {
	id := uuid.NewV4()
	p, err := PoliciesUnder("2.25." + new(big.Int).SetBytes(id[:]).String())
	if err != nil {
		panic(err) // the arc is digits and dots
	}
	return p
}

// PoliciesUnder is policies under arc, an OID of the PKI's own: its children
// 1 to 4 are the PIV authentication, card authentication, hardware and
// content signing policies.
func PoliciesUnder(arc string) (Policies, error) {
	var oids [4]x509.OID
	for i := range oids {
		o, err := x509.ParseOID(arc + "." + strconv.Itoa(i+1))
		if err != nil {
			return Policies{}, fmt.Errorf("policy arc %q: %w", arc, err)
		}
		oids[i] = o
	}
	return Policies{Authentication: oids[0], CardAuth: oids[1], Hardware: oids[2], ContentSigning: oids[3]}, nil
}

// Validate reports what is wrong with c, if anything.
func (c *Config) Validate() error {
	var errs []error
	switch c.Profile {
	case ProfilePIV:
		if !digits(c.FASCN.AgencyCode, 4) || !digits(c.FASCN.SystemCode, 4) {
			errs = append(errs, errors.New("a PIV PKI's FASC-N agency and system codes are 4 digits each"))
		}
	case ProfilePIVI:
		if c.FASCN.AgencyCode != piviAgencyCode || c.FASCN.SystemCode != piviSystemCode {
			errs = append(errs, fmt.Errorf("a PIV-I PKI's FASC-N agency and system codes are %s and %s", piviAgencyCode, piviSystemCode))
		}
	default:
		errs = append(errs, fmt.Errorf("profile %v: not %v or %v", c.Profile, ProfilePIV, ProfilePIVI))
	}
	if c.Organization == "" {
		errs = append(errs, errors.New("no organization"))
	}
	if c.Country != "" && len(c.Country) != 2 {
		errs = append(errs, fmt.Errorf("country %q: not a two-letter code", c.Country))
	}
	if err := checkBaseURL(c.BaseURL); err != nil {
		errs = append(errs, err)
	}
	for _, p := range []struct {
		name string
		oid  x509.OID
	}{
		{"authentication", c.Policies.Authentication},
		{"card_auth", c.Policies.CardAuth},
		{"hardware", c.Policies.Hardware},
		{"content_signing", c.Policies.ContentSigning},
	} {
		if b, _ := p.oid.MarshalBinary(); len(b) == 0 {
			errs = append(errs, fmt.Errorf("no %s policy", p.name))
		}
	}
	v := c.Validity
	if v.Root <= 0 || v.IssuingCA <= 0 || v.ContentSigning <= 0 || v.Card <= 0 {
		errs = append(errs, errors.New("every validity is a positive number of days"))
	}
	if v.Card > 6*365+1 {
		errs = append(errs, fmt.Errorf("cards of %d days: FIPS 201-3 has a card last at most six years", v.Card))
	}
	if err := c.Algorithms.CA.checkCA(); err != nil {
		errs = append(errs, err)
	}
	if _, err := c.Algorithms.Card.check(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// checkBaseURL refuses a base URL that is not http: a relying party fetching
// a CRL over https would have to check the server certificate's revocation
// first, with that very CRL, so clients refuse https distribution points.
func checkBaseURL(base string) error {
	if base == "" {
		return nil
	}
	u, err := url.Parse(base)
	if err != nil {
		return fmt.Errorf("base URL %q: %w", base, err)
	}
	if u.Scheme != "http" || u.Host == "" {
		return fmt.Errorf("base URL %q: CRLs and certificates are published over http, not %q, so that a relying party can fetch them without checking a TLS certificate's revocation first", base, u.Scheme)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("base URL %q: has a query or fragment", base)
	}
	return nil
}

// url is the URL of name under the base URL, or "" where there is none.
func (c *Config) url(name string) string {
	if c.BaseURL == "" {
		return ""
	}
	return strings.TrimSuffix(c.BaseURL, "/") + "/" + url.PathEscape(name)
}

func digits(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
