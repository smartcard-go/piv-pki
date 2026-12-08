package pki

//go:generate go tool -modfile=tools/go.mod enumer -type=Profile,Role,Algorithm,Reason -linecomment -text -output enums_enumer.go

// Profile is which credentials the PKI issues: PIV, FIPS 201-3, or PIV-I,
// the Federal Bridge's PIV Interoperable profile for issuers outside the
// federal government.
type Profile int

// The profiles.
const (
	ProfilePIV  Profile = iota + 1 // piv
	ProfilePIVI                    // piv-i
)

// Role is what an authority of the PKI's is for.
type Role int

// The roles.
const (
	RoleRoot           Role = iota + 1 // root
	RoleIssuing                        // issuing
	RoleContentSigning                 // content-signing
)

// Algorithm is a key algorithm the PKI generates keys of, as SP 800-78-5
// lists them for PIV.
type Algorithm int

// The algorithms.
const (
	ECCP256 Algorithm = iota + 1 // p256
	ECCP384                      // p384
	RSA2048                      // rsa2048
	RSA3072                      // rsa3072
)

// Reason is why a certificate is revoked: an RFC 5280 §5.3.1 CRLReason.
type Reason int

// The reasons a PKI revokes for.
const (
	ReasonUnspecified          Reason = 0 // unspecified
	ReasonKeyCompromise        Reason = 1 // key-compromise
	ReasonCACompromise         Reason = 2 // ca-compromise
	ReasonAffiliationChanged   Reason = 3 // affiliation-changed
	ReasonSuperseded           Reason = 4 // superseded
	ReasonCessationOfOperation Reason = 5 // cessation-of-operation
	ReasonCertificateHold      Reason = 6 // certificate-hold
	ReasonPrivilegeWithdrawn   Reason = 9 // privilege-withdrawn
)
