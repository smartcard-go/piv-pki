package pki

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Record is a certificate the PKI has issued, in issued/<serial>.json: what
// a CRL, a revocation and a report are made from.
type Record struct {
	Serial  string `json:"serial"` // upper-case hex
	Issuer  string `json:"issuer"` // the authority that issued it
	Kind    string `json:"kind"`   // root, issuing, content-signing, or the card slot: 9a, 9c, 9d, 9e
	Subject string `json:"subject"`

	// CardUUID is the card a card certificate is for.
	CardUUID string `json:"card_uuid,omitempty"`

	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`

	// Revoked is when and why it was revoked; nil while it is not.
	Revoked *Revocation `json:"revoked,omitempty"`

	// Certificate is the certificate, PEM.
	Certificate string `json:"certificate"`
}

// Revocation is a certificate's revocation: when, and why, as an RFC 5280
// §5.3.1 reason code.
type Revocation struct {
	Time   time.Time `json:"time"`
	Reason Reason    `json:"reason"`
}

// ErrNotIssued is a serial the PKI has not issued.
var ErrNotIssued = errors.New("pki: no certificate of that serial was issued here")

// ErrRevoked is a certificate revoked already.
var ErrRevoked = errors.New("pki: revoked already")

// serialHex is a serial number as a record names it.
func serialHex(n *big.Int) string { return strings.ToUpper(n.Text(16)) }

// record writes the record of cert, issued as r says.
func (p *PKI) record(cert *x509.Certificate, r *Record) error {
	r.Serial = serialHex(cert.SerialNumber)
	r.Subject = cert.Subject.String()
	r.NotBefore, r.NotAfter = cert.NotBefore, cert.NotAfter
	r.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	// The records name the cardholders: theirs, and the PKI operator's,
	// to read.
	d := filepath.Join(p.dir, "issued")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	path := filepath.Join(d, r.Serial+".json")
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("pki: serial %s was issued already", r.Serial) // 159 random bits: never
	}
	return writeJSON(path, r, 0o600)
}

// Record is the record of the certificate whose serial is serial, in hex.
func (p *PKI) Record(serial string) (Record, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.recordBySerial(serial)
}

func (p *PKI) recordBySerial(serial string) (Record, error) {
	serial = strings.ToUpper(strings.TrimPrefix(strings.TrimPrefix(serial, "0x"), "0X"))
	n, ok := new(big.Int).SetString(serial, 16)
	if !ok || n.Sign() <= 0 {
		return Record{}, fmt.Errorf("pki: serial %q is not a positive hex number", serial)
	}
	var r Record
	if err := readJSON(filepath.Join(p.dir, "issued", serialHex(n)+".json"), &r); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Record{}, fmt.Errorf("%w: %s", ErrNotIssued, serial)
		}
		return Record{}, err
	}
	return r, nil
}

// Records are every certificate the PKI has issued, by serial.
func (p *PKI) Records() ([]Record, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.records()
}

func (p *PKI) records() ([]Record, error) {
	entries, err := os.ReadDir(filepath.Join(p.dir, "issued"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]Record, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		var r Record
		if err := readJSON(filepath.Join(p.dir, "issued", e.Name()), &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return sortedBySerial(out), nil
}

// Revoke revokes the certificate whose serial is serial, for reason. Its
// issuer's next CRL lists it.
func (p *PKI) Revoke(serial string, reason Reason) (Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.revoke(serial, reason)
}

func (p *PKI) revoke(serial string, reason Reason) (Record, error) {
	r, err := p.recordBySerial(serial)
	if err != nil {
		return Record{}, err
	}
	if r.Revoked != nil {
		return r, fmt.Errorf("%w: %s, on %s", ErrRevoked, r.Serial, r.Revoked.Time.Format(time.DateOnly))
	}
	if r.Kind == RoleRoot.String() {
		return r, errors.New("pki: the root is not revoked: it is the trust anchor, taken out of trust stores")
	}
	r.Revoked = &Revocation{Time: p.now().UTC(), Reason: reason}
	if err := writeJSON(filepath.Join(p.dir, "issued", r.Serial+".json"), &r, 0o600); err != nil {
		return Record{}, err
	}
	return r, nil
}

// RevokeCard revokes every certificate of the card whose Card UUID is
// cardUUID that is not revoked already: a card lost, or replaced.
func (p *PKI) RevokeCard(cardUUID string, reason Reason) ([]Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rs, err := p.records()
	if err != nil {
		return nil, err
	}
	var out []Record
	for i := range rs {
		if !strings.EqualFold(rs[i].CardUUID, cardUUID) || rs[i].Revoked != nil {
			continue
		}
		r, err := p.revoke(rs[i].Serial, reason)
		if err != nil {
			return out, err
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("pki: no certificate of card %s is left to revoke", cardUUID)
	}
	return out, nil
}
