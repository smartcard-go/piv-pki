package pki

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ocsp"
)

// DefaultOCSPValidity is how long an OCSP response lasts: its next update is
// due within it.
const DefaultOCSPValidity = 24 * time.Hour

// defaultOCSPResponderDays is an OCSP responder's lifetime where pki.json
// names none: short, as its certificate is never checked for revocation.
const defaultOCSPResponderDays = 90

// oidOCSPNoCheck is id-pkix-ocsp-nocheck, RFC 6960 §4.2.2.2.1: a relying
// party does not check the responder's own certificate for revocation.
var oidOCSPNoCheck = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}

// ocspURL is where the PKI answers OCSP, where it has a base URL.
func (c *Config) ocspURL() string { return c.url("ocsp") }

func (v Validity) ocspResponder() int {
	if v.OCSPResponder > 0 {
		return v.OCSPResponder
	}
	return defaultOCSPResponderDays
}

// ocspResponderTemplate is a delegated OCSP responder's certificate, RFC 6960
// §4.2.2.2: an end entity of the issuing CA's that signs OCSP responses for
// it, which a relying party need not check.
func (c *Config) ocspResponderTemplate(name, issuer string, now time.Time) (*x509.Certificate, error) {
	nocheck, err := asn1.Marshal(asn1.NullRawValue)
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		Subject:               c.subject(name),
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(0, 0, c.Validity.ocspResponder()),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		ExtraExtensions:       []pkix.Extension{{Id: oidOCSPNoCheck, Value: nocheck}},
	}
	if u := c.url(issuer + ".p7c"); u != "" {
		t.IssuingCertificateURL = []string{u}
	}
	return t, nil
}

// NewOCSPResponder issues a new OCSP responder for the issuing CA named
// issuer, with a new key, named for the day, and makes it the one that
// answers for the CA. The one before it is kept, and lapses on its own.
func (p *PKI) NewOCSPResponder(issuer string) (*Authority, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key, ca, err := p.signerByName(issuer)
	if err != nil {
		return nil, err
	}
	if ca.Role != RoleIssuing {
		return nil, fmt.Errorf("pki: %q is a %s: OCSP answers for issuing CAs", issuer, ca.Role)
	}
	now := p.now()
	name := fmt.Sprintf("ocsp-%s-%s", issuer, now.UTC().Format("20060102"))
	if _, err := p.authority(name); err == nil {
		return nil, fmt.Errorf("pki: %s has an OCSP responder of today's already: %s", issuer, name)
	}
	tmpl, err := p.config.ocspResponderTemplate(name, issuer, now)
	if err != nil {
		return nil, err
	}
	a, err := p.newAuthority(name, RoleOCSPResponder, ca, key, tmpl)
	if err != nil {
		return nil, err
	}
	if p.config.OCSPResponders == nil {
		p.config.OCSPResponders = map[string]string{}
	}
	p.config.OCSPResponders[issuer] = name
	return a, writeJSON(filepath.Join(p.dir, "pki.json"), p.config, 0o644)
}

// responder answers OCSP for one issuing CA.
type responder struct {
	ca   *Authority
	cert *x509.Certificate // the responder's
	key  crypto.Signer
}

// Handler serves what relying parties fetch under the base URL's path: the
// CRLs and certificate bundles in publish/, and OCSP at ocsp, as RFC 6960
// Appendix A has it, POST and GET. It opens each issuing CA's OCSP responder
// key now, and answers from the record as it stands at each request.
func (p *PKI) Handler() (http.Handler, error) {
	p.mu.RLock()
	responders := map[string]*responder{}
	for issuer, name := range p.config.OCSPResponders {
		ca, err := p.authority(issuer)
		if err != nil {
			p.mu.RUnlock()
			return nil, err
		}
		key, a, err := p.signerByName(name)
		if err != nil {
			p.mu.RUnlock()
			return nil, err
		}
		responders[issuer] = &responder{ca: ca, cert: a.Certificate, key: key}
	}
	baseURL := p.config.BaseURL
	p.mu.RUnlock()

	prefix := "/"
	if baseURL != "" {
		u, err := url.Parse(baseURL)
		if err != nil {
			return nil, err
		}
		prefix = strings.TrimSuffix(u.Path, "/") + "/"
	}
	const (
		maxOCSPGet         = 8 << 10
		maxOCSPConcurrency = 8
	)
	sem := make(chan struct{}, maxOCSPConcurrency)
	acquire := func(w http.ResponseWriter, r *http.Request) (func(), bool) {
		select {
		case sem <- struct{}{}:
			return func() { <-sem }, true
		case <-r.Context().Done():
			p.writeOCSP(w, ocsp.TryLaterErrorResponse)
			return nil, false
		case <-time.After(2 * time.Second):
			p.writeOCSP(w, ocsp.TryLaterErrorResponse)
			return nil, false
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST "+prefix+"ocsp", func(w http.ResponseWriter, r *http.Request) {
		der, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			http.Error(w, "the request", http.StatusBadRequest)
			return
		}
		release, ok := acquire(w, r)
		if !ok {
			return
		}
		defer release()
		p.answerOCSP(w, responders, der)
	})
	mux.HandleFunc("GET "+prefix+"ocsp/{request...}", func(w http.ResponseWriter, r *http.Request) {
		raw := r.PathValue("request")
		if len(raw) > maxOCSPGet {
			p.writeOCSP(w, ocsp.MalformedRequestErrorResponse)
			return
		}
		der, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			p.writeOCSP(w, ocsp.MalformedRequestErrorResponse)
			return
		}
		release, ok := acquire(w, r)
		if !ok {
			return
		}
		defer release()
		p.answerOCSP(w, responders, der)
	})
	mux.HandleFunc("GET "+prefix+"{file}", func(w http.ResponseWriter, r *http.Request) {
		name := path.Base(r.PathValue("file"))
		types := map[string]string{".crl": "application/pkix-crl", ".p7c": "application/pkcs7-mime"}
		typ, ok := types[path.Ext(name)]
		if !ok {
			http.NotFound(w, r)
			return
		}
		f, err := os.OpenInRoot(filepath.Join(p.dir, "publish"), name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			http.Error(w, "", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", typ)
		http.ServeContent(w, r, name, st.ModTime(), f)
	})
	return mux, nil
}

// answerOCSP answers der, an OCSP request: for a certificate of an issuing
// CA's, good, or revoked, as the record has it, or unknown where the CA did
// not issue it; for any other issuer, unauthorized.
func (p *PKI) answerOCSP(w http.ResponseWriter, responders map[string]*responder, der []byte) {
	req, err := ocsp.ParseRequest(der)
	if err != nil {
		p.writeOCSP(w, ocsp.MalformedRequestErrorResponse)
		return
	}
	var r *responder
	for _, c := range responders {
		if matchesIssuer(req, c.ca.Certificate) {
			r = c
			break
		}
	}
	if r == nil {
		p.writeOCSP(w, ocsp.UnauthorizedErrorResponse)
		return
	}
	now := p.now().UTC()
	if now.Before(r.cert.NotBefore) || !now.Before(r.cert.NotAfter) {
		p.writeOCSP(w, ocsp.TryLaterErrorResponse)
		return
	}
	nextUpdate := now.Add(DefaultOCSPValidity)
	if nextUpdate.After(r.cert.NotAfter) {
		nextUpdate = r.cert.NotAfter
	}
	tmpl := ocsp.Response{
		Status:       ocsp.Unknown,
		SerialNumber: req.SerialNumber,
		ThisUpdate:   now,
		NextUpdate:   nextUpdate,
		Certificate:  r.cert,
		IssuerHash:   req.HashAlgorithm,
	}
	if req.SerialNumber != nil && req.SerialNumber.Sign() > 0 && req.SerialNumber.BitLen() <= 160 {
		switch rec, err := p.Record(serialHex(req.SerialNumber)); {
		case err != nil && !errors.Is(err, ErrNotIssued):
			p.writeOCSP(w, ocsp.InternalErrorErrorResponse)
			return
		case err != nil || rec.Issuer != r.ca.Name:
			// Never issued by this CA: unknown, never good.
		case rec.Revoked != nil:
			tmpl.Status, tmpl.RevokedAt, tmpl.RevocationReason = ocsp.Revoked, rec.Revoked.Time, int(rec.Revoked.Reason)
		default:
			tmpl.Status = ocsp.Good
		}
	}
	resp, err := ocsp.CreateResponse(r.ca.Certificate, r.cert, tmpl, r.key)
	if err != nil {
		p.writeOCSP(w, ocsp.InternalErrorErrorResponse)
		return
	}
	p.writeOCSP(w, resp)
}

func (p *PKI) writeOCSP(w http.ResponseWriter, resp []byte) {
	w.Header().Set("Content-Type", "application/ocsp-response")
	_, _ = w.Write(resp)
}

// matchesIssuer reports whether req names ca as the issuer: the hashes of
// its name and key, with the request's hash.
func matchesIssuer(req *ocsp.Request, ca *x509.Certificate) bool {
	if !req.HashAlgorithm.Available() {
		return false
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(ca.RawSubjectPublicKeyInfo, &spki); err != nil {
		return false
	}
	name, key := req.HashAlgorithm.New(), req.HashAlgorithm.New()
	name.Write(ca.RawSubject)
	key.Write(spki.PublicKey.Bytes)
	return bytes.Equal(name.Sum(nil), req.IssuerNameHash) && bytes.Equal(key.Sum(nil), req.IssuerKeyHash)
}
