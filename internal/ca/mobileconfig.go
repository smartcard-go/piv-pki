package ca

import (
	"crypto/x509"
	"fmt"
	"uuid"

	"howett.net/plist"
)

type mobileConfigProfile struct {
	PayloadContent           []mobileConfigCertPayload `plist:"PayloadContent"`
	PayloadDescription       string                    `plist:"PayloadDescription"`
	PayloadDisplayName       string                    `plist:"PayloadDisplayName"`
	PayloadIdentifier        string                    `plist:"PayloadIdentifier"`
	PayloadOrganization      string                    `plist:"PayloadOrganization"`
	PayloadRemovalDisallowed bool                      `plist:"PayloadRemovalDisallowed"`
	PayloadType              string                    `plist:"PayloadType"`
	PayloadUUID              string                    `plist:"PayloadUUID"`
	PayloadVersion           int                       `plist:"PayloadVersion"`
}

type mobileConfigCertPayload struct {
	PayloadCertificateFileName string `plist:"PayloadCertificateFileName"`
	PayloadContent             []byte `plist:"PayloadContent"`
	PayloadDescription         string `plist:"PayloadDescription"`
	PayloadDisplayName         string `plist:"PayloadDisplayName"`
	PayloadIdentifier          string `plist:"PayloadIdentifier"`
	PayloadType                string `plist:"PayloadType"`
	PayloadUUID                string `plist:"PayloadUUID"`
	PayloadVersion             int    `plist:"PayloadVersion"`
}

// BuildAppleMobileConfig builds an Apple Configuration Profile (.mobileconfig)
// XML plist via howett.net/plist installing root (and any additional chain
// certificates) on macOS and iOS devices.
func BuildAppleMobileConfig(caName, org string, root *x509.Certificate, extras ...*x509.Certificate) ([]byte, error) {
	if org == "" {
		org = root.Subject.CommonName
	}
	if org == "" {
		org = caName
	}

	all := append([]*x509.Certificate{root}, extras...)
	payloads := make([]mobileConfigCertPayload, 0, len(all))
	for i, c := range all {
		payloadType := "com.apple.security.root"
		if i > 0 || !c.IsCA || c.Subject.String() != c.Issuer.String() {
			payloadType = "com.apple.security.pkcs1"
		}
		cn := c.Subject.CommonName
		if cn == "" {
			cn = fmt.Sprintf("%s-%d", caName, i)
		}
		certUUID := uuid.NewV4().String()
		payloads = append(payloads, mobileConfigCertPayload{
			PayloadCertificateFileName: cn + ".cer",
			PayloadContent:             c.Raw,
			PayloadDescription:         "Installs CA certificate " + cn,
			PayloadDisplayName:         cn,
			PayloadIdentifier:          "com.smartcard-go.piv-pki.cert." + certUUID,
			PayloadType:                payloadType,
			PayloadUUID:                certUUID,
			PayloadVersion:             1,
		})
	}

	profile := mobileConfigProfile{
		PayloadContent:           payloads,
		PayloadDescription:       "Trusts the " + org + " CA hierarchy",
		PayloadDisplayName:       org + " CA",
		PayloadIdentifier:        "com.smartcard-go.piv-pki.profile." + caName,
		PayloadOrganization:      org,
		PayloadRemovalDisallowed: false,
		PayloadType:              "Configuration",
		PayloadUUID:              uuid.NewV4().String(),
		PayloadVersion:           1,
	}
	return plist.MarshalIndent(profile, plist.XMLFormat, "\t")
}
