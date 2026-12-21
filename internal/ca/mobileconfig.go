package ca

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"uuid"
)

// BuildAppleMobileConfig builds an Apple Configuration Profile (.mobileconfig)
// XML plist installing cert (and any additional chain certificates) on macOS
// and iOS devices.
func BuildAppleMobileConfig(caName, org string, root *x509.Certificate, extras ...*x509.Certificate) ([]byte, error) {
	if org == "" {
		org = root.Subject.CommonName
	}
	if org == "" {
		org = caName
	}
	topUUID := uuid.NewV4().String()

	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	buf.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	buf.WriteString(`<plist version="1.0">` + "\n<dict>\n")
	buf.WriteString("\t<key>PayloadContent</key>\n\t<array>\n")

	all := append([]*x509.Certificate{root}, extras...)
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
		b64 := base64.StdEncoding.EncodeToString(c.Raw)
		buf.WriteString("\t\t<dict>\n")
		writePlistKV(&buf, "\t\t\t", "PayloadCertificateFileName", cn+".cer")
		buf.WriteString("\t\t\t<key>PayloadContent</key>\n\t\t\t<data>")
		buf.WriteString(b64)
		buf.WriteString("</data>\n")
		writePlistKV(&buf, "\t\t\t", "PayloadDescription", "Installs CA certificate "+cn)
		writePlistKV(&buf, "\t\t\t", "PayloadDisplayName", cn)
		writePlistKV(&buf, "\t\t\t", "PayloadIdentifier", "com.smartcard-go.piv-pki.cert."+certUUID)
		writePlistKV(&buf, "\t\t\t", "PayloadType", payloadType)
		writePlistKV(&buf, "\t\t\t", "PayloadUUID", certUUID)
		buf.WriteString("\t\t\t<key>PayloadVersion</key>\n\t\t\t<integer>1</integer>\n")
		buf.WriteString("\t\t</dict>\n")
	}

	buf.WriteString("\t</array>\n")
	writePlistKV(&buf, "\t", "PayloadDescription", "Trusts the "+org+" CA hierarchy")
	writePlistKV(&buf, "\t", "PayloadDisplayName", org+" CA")
	writePlistKV(&buf, "\t", "PayloadIdentifier", "com.smartcard-go.piv-pki.profile."+caName)
	writePlistKV(&buf, "\t", "PayloadOrganization", org)
	buf.WriteString("\t<key>PayloadRemovalDisallowed</key>\n\t<false/>\n")
	writePlistKV(&buf, "\t", "PayloadType", "Configuration")
	writePlistKV(&buf, "\t", "PayloadUUID", topUUID)
	buf.WriteString("\t<key>PayloadVersion</key>\n\t<integer>1</integer>\n")
	buf.WriteString("</dict>\n</plist>\n")
	return buf.Bytes(), nil
}

func writePlistKV(buf *bytes.Buffer, indent, key, val string) {
	buf.WriteString(indent + "<key>")
	_ = xml.EscapeText(buf, []byte(key))
	buf.WriteString("</key>\n" + indent + "<string>")
	_ = xml.EscapeText(buf, []byte(val))
	buf.WriteString("</string>\n")
}
