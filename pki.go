package pki

import (
	"cmp"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/smartcard-go/piv-pki/internal/pkcs8"
)

// PKI is a public key infrastructure in a directory:
//
//	pki.json                 the configuration
//	ca/<name>/authority.json each authority: its role, issuer and key
//	ca/<name>/certificate.pem
//	ca/<name>/key.pem        its private key, encrypted (PKCS #8, PBES2)
//	issued/<serial>.json     every certificate the PKI has issued
//	publish/                 what is served under the base URL: CRLs
//
// A PKI is safe for concurrent use once opened or initialized.
type PKI struct {
	mu     sync.RWMutex
	dir    string
	config Config

	// Passphrase is the passphrase of the named authority's key: asked for,
	// or from the environment.
	Passphrase func(name string) ([]byte, error)

	// Now is the time; time.Now where nil.
	Now func() time.Time
}

// Authority is a credential of the PKI's own: a CA, or the content signing key.
type Authority struct {
	Name      string `json:"name"`
	Role      Role   `json:"role"`
	Issuer    string `json:"issuer"` // the authority that issued it; its own name for the root
	Key       KeyRef `json:"key"`
	CRLNumber int64  `json:"crl_number,omitempty"` // the last CRL's number

	// Certificate is its certificate.
	Certificate *x509.Certificate `json:"-"`
}

// KeyRef is where an authority's private key is: a file of the PKI's,
// encrypted with a passphrase.
type KeyRef struct {
	File string `json:"file,omitempty"`
}

// ErrExists is a PKI made in a directory that holds one.
var ErrExists = errors.New("pki: the directory holds a PKI")

// Names are the names of the authorities Init makes.
type Names struct {
	Root, IssuingCA, ContentSigning string
}

// DefaultNames are root, and the issuing CA and content signing key named for the
// year, so that their successors can have names of their own.
func DefaultNames(now time.Time) Names {
	y := strconv.Itoa(now.Year())
	return Names{Root: "root", IssuingCA: "issuing-ca-" + y, ContentSigning: "content-signing-" + y}
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func checkName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("pki: authority name %q: lower-case letters, digits, '.', '_' and '-', at most 64", name)
	}
	return nil
}

// Init makes a PKI in dir from scratch: a root CA, an issuing CA it
// certifies, and a content signing key the issuing CA certifies, each with a new
// key encrypted with its passphrase, and the CAs' first CRLs.
func Init(dir string, config *Config, names Names, passphrase func(name string) ([]byte, error)) (*PKI, error) {
	c := *config
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	for _, n := range []string{names.Root, names.IssuingCA, names.ContentSigning} {
		if err := checkName(n); err != nil {
			return nil, err
		}
	}
	if names.Root == names.IssuingCA || names.Root == names.ContentSigning || names.IssuingCA == names.ContentSigning {
		return nil, errors.New("pki: the authorities need names of their own")
	}
	if _, err := os.Stat(filepath.Join(dir, "pki.json")); err == nil {
		return nil, fmt.Errorf("%w: %s", ErrExists, dir)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	c.IssuingCA, c.ContentSigning = names.IssuingCA, names.ContentSigning
	p := &PKI{dir: dir, config: c, Passphrase: passphrase}
	now := p.now()

	rootKey, err := c.Algorithms.CA.generate()
	if err != nil {
		return nil, err
	}
	root := &Authority{Name: names.Root, Role: RoleRoot, Issuer: names.Root}
	tmpl, err := c.rootTemplate(names.Root, now)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, rootKey.Public(), rootKey)
	if err != nil {
		return nil, fmt.Errorf("pki: the root certificate: %w", err)
	}
	if root.Certificate, err = x509.ParseCertificate(der); err != nil {
		return nil, err
	}
	if err := p.record(root.Certificate, &Record{Issuer: names.Root, Kind: RoleRoot.String()}); err != nil {
		return nil, err
	}
	if err := p.saveAuthority(root, rootKey); err != nil {
		return nil, err
	}

	issuing, err := p.newAuthority(names.IssuingCA, RoleIssuing, root, rootKey, c.issuingTemplate(names.IssuingCA, names.Root, now))
	if err != nil {
		return nil, err
	}
	issuingKey, err := p.signer(issuing)
	if err != nil {
		return nil, err
	}
	if _, err := p.newAuthority(names.ContentSigning, RoleContentSigning, issuing, issuingKey, c.contentSigningTemplate(names.ContentSigning, names.IssuingCA, now)); err != nil {
		return nil, err
	}
	if err := writeJSON(filepath.Join(dir, "pki.json"), p.config, 0o644); err != nil {
		return nil, err
	}
	if _, err := p.NewOCSPResponder(names.IssuingCA); err != nil {
		return nil, err
	}
	for _, a := range []*Authority{root, issuing} {
		key := rootKey
		if a == issuing {
			key = issuingKey
		}
		if _, err := p.crl(a, key, DefaultCRLValidity); err != nil {
			return nil, err
		}
	}
	if err := p.PublishCertificates(); err != nil {
		return nil, err
	}
	return p, nil
}

// newAuthority makes an authority named name with a new key, certified by
// issuer with tmpl, and saves it.
func (p *PKI) newAuthority(name string, role Role, issuer *Authority, issuerKey crypto.Signer, tmpl *x509.Certificate) (*Authority, error) {
	key, err := p.config.Algorithms.CA.generate()
	if err != nil {
		return nil, err
	}
	a := &Authority{Name: name, Role: role, Issuer: issuer.Name}
	if a.Certificate, err = p.issue(issuer, issuerKey, tmpl, key.Public(), &Record{Kind: role.String()}); err != nil {
		return nil, fmt.Errorf("pki: the %s certificate: %w", name, err)
	}
	if err := p.saveAuthority(a, key); err != nil {
		return nil, err
	}
	return a, nil
}

// Open is the PKI in dir.
func Open(dir string, passphrase func(name string) ([]byte, error)) (*PKI, error) {
	b, err := os.ReadFile(filepath.Join(dir, "pki.json"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("pki: %s holds no PKI: make one with piv-pki init", dir)
		}
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("pki: %s: %w", filepath.Join(dir, "pki.json"), err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("pki: %s: %w", filepath.Join(dir, "pki.json"), err)
	}
	return &PKI{dir: dir, config: c, Passphrase: passphrase}, nil
}

// Config is the PKI's configuration.
func (p *PKI) Config() Config {
	p.mu.RLock()
	defer p.mu.RUnlock()
	c := p.config
	c.OCSPResponders = maps.Clone(p.config.OCSPResponders)
	return c
}

// Dir is the PKI's directory.
func (p *PKI) Dir() string { return p.dir }

func (p *PKI) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Authority is the authority named name.
func (p *PKI) Authority(name string) (*Authority, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.authority(name)
}

func (p *PKI) authority(name string) (*Authority, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	d := filepath.Join(p.dir, "ca", name)
	var a Authority
	if err := readJSON(filepath.Join(d, "authority.json"), &a); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("pki: no authority %q", name)
		}
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(d, "certificate.pem"))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("pki: %s holds no certificate", filepath.Join(d, "certificate.pem"))
	}
	if a.Certificate, err = x509.ParseCertificate(block.Bytes); err != nil {
		return nil, err
	}
	return &a, nil
}

// Authorities are the PKI's authorities, by name.
func (p *PKI) Authorities() ([]*Authority, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.authorities()
}

func (p *PKI) authorities() ([]*Authority, error) {
	entries, err := os.ReadDir(filepath.Join(p.dir, "ca"))
	if err != nil {
		return nil, err
	}
	var out []*Authority
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		a, err := p.authority(e.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// saveAuthority writes a, and key encrypted with a's passphrase.
func (p *PKI) saveAuthority(a *Authority, key crypto.Signer) error {
	d := filepath.Join(p.dir, "ca", a.Name)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	if p.Passphrase == nil {
		return errors.New("pki: no passphrase to encrypt the keys with")
	}
	pass, err := p.Passphrase(a.Name)
	if err != nil {
		return err
	}
	defer clear(pass)
	enc, err := pkcs8.Encrypt(key, pass)
	if err != nil {
		return err
	}
	a.Key = KeyRef{File: "key.pem"}
	if err := writeFile(filepath.Join(d, "key.pem"), enc, 0o600); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(d, "certificate.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.Certificate.Raw}), 0o644); err != nil {
		return err
	}
	return writeJSON(filepath.Join(d, "authority.json"), a, 0o644)
}

// Signer is the private key of the authority named name, which its
// passphrase decrypts, checked against its certificate.
func (p *PKI) Signer(name string) (crypto.Signer, *Authority, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.signerByName(name)
}

func (p *PKI) signerByName(name string) (crypto.Signer, *Authority, error) {
	a, err := p.authority(name)
	if err != nil {
		return nil, nil, err
	}
	key, err := p.signer(a)
	return key, a, err
}

func (p *PKI) signer(a *Authority) (crypto.Signer, error) {
	if a.Key.File == "" {
		return nil, fmt.Errorf("pki: authority %q has no key file", a.Name)
	}
	f, err := os.OpenInRoot(filepath.Join(p.dir, "ca", a.Name), a.Key.File)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	if p.Passphrase == nil {
		return nil, errors.New("pki: no passphrase to decrypt the keys with")
	}
	pass, err := p.Passphrase(a.Name)
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	key, err := pkcs8.Decrypt(b, pass)
	if err != nil {
		return nil, fmt.Errorf("pki: the key of %q: %w", a.Name, err)
	}
	if !samePublic(key, a.Certificate) {
		return nil, fmt.Errorf("pki: the key of %q is not its certificate's", a.Name)
	}
	return key, nil
}

// issue certifies pub with tmpl, signed by issuer's key, never past issuer's
// own expiry, and records the certificate.
func (p *PKI) issue(issuer *Authority, key crypto.Signer, tmpl *x509.Certificate, pub crypto.PublicKey, r *Record) (*x509.Certificate, error) {
	if !p.now().Before(issuer.Certificate.NotAfter) {
		return nil, fmt.Errorf("pki: %q expired on %s", issuer.Name, issuer.Certificate.NotAfter.Format(time.DateOnly))
	}
	if tmpl.NotAfter.After(issuer.Certificate.NotAfter) {
		tmpl.NotAfter = issuer.Certificate.NotAfter
	}
	tmpl.SerialNumber = nil                        // a random 20-octet serial, as RFC 5280 §4.1.2.2 has it
	if !tmpl.IsCA && len(tmpl.SubjectKeyId) == 0 { // Go makes a CA's
		id, err := keyID(pub)
		if err != nil {
			return nil, err
		}
		tmpl.SubjectKeyId = id
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer.Certificate, pub, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	r.Issuer = issuer.Name
	if err := p.record(cert, r); err != nil {
		return nil, err
	}
	return cert, nil
}

// writeJSON writes v to path, indented, through a temporary file.
func writeJSON(path string, v any, perm os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'), perm)
}

func readJSON(path string, v any) error {
	// Paths are the PKI's own: a serial from a request, as OCSP's, is parsed
	// as a number and named again in hex first.
	b, err := os.ReadFile(path) //nolint:gosec // G703, as above
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("pki: %s: %w", path, err)
	}
	return nil
}

// writeFile writes b to path through a temporary file renamed over it, so
// that a reader never finds it half written.
func writeFile(path string, b []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// sortedBySerial sorts records by serial.
func sortedBySerial(rs []Record) []Record {
	slices.SortFunc(rs, func(a, b Record) int {
		return cmp.Or(cmp.Compare(len(a.Serial), len(b.Serial)), cmp.Compare(a.Serial, b.Serial))
	})
	return rs
}
