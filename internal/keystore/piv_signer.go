package keystore

import (
	"context"
	"crypto"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"

	"github.com/awnumar/memguard"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
)

// PIVKeyPEMType is the PEM block type used to store a PIV hardware key handle
// in the authorities table. It holds only the reader hint and slot reference —
// never any private key material.
const PIVKeyPEMType = "PIV HARDWARE KEY"

// PIVKeyHandle identifies a hardware-resident CA signing key on a PIV card.
type PIVKeyHandle struct {
	Reader string `json:"reader,omitempty"`
	Slot   string `json:"slot"` // hex slot ID, e.g. "9c" or "9a"
}

// MarshalPIVKeyHandle encodes a PIVKeyHandle into a PEM block.
func MarshalPIVKeyHandle(h PIVKeyHandle) ([]byte, error) {
	if h.Slot == "" {
		return nil, errors.New("keystore: PIV key handle requires a slot")
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: PIVKeyPEMType, Bytes: raw}), nil
}

// ParsePIVKeyHandle decodes a PIV HARDWARE KEY PEM block.
func ParsePIVKeyHandle(data []byte) (PIVKeyHandle, error) {
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != PIVKeyPEMType {
		return PIVKeyHandle{}, errors.New("keystore: not a PIV HARDWARE KEY PEM block")
	}
	var h PIVKeyHandle
	if err := json.Unmarshal(blk.Bytes, &h); err != nil {
		return PIVKeyHandle{}, fmt.Errorf("keystore: parse PIV key handle: %w", err)
	}
	if _, err := ParsePIVSlot(h.Slot); err != nil {
		return PIVKeyHandle{}, err
	}
	return h, nil
}

// IsPIVKeyPEM reports whether data is a PIV HARDWARE KEY PEM handle.
func IsPIVKeyPEM(data []byte) bool {
	blk, _ := pem.Decode(data)
	return blk != nil && blk.Type == PIVKeyPEMType
}

// ParsePIVSlot parses a PIV slot identifier ("9a", "9c", "9d", "9e", or "82"-"95").
func ParsePIVSlot(s string) (piv.Slot, error) {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	if s == "" {
		return 0, errors.New("keystore: empty PIV slot")
	}
	v, err := strconv.ParseUint(s, 16, 8)
	if err != nil {
		return 0, fmt.Errorf("keystore: invalid PIV slot %q: %w", s, err)
	}
	return piv.Slot(byte(v)), nil
}

// PIVSigner implements crypto.Signer backed by a physical PIV smart card or
// YubiKey via smartcard-go/piv. The private key never leaves the smart card;
// the cardholder PIN is held sealed in a memguard enclave.
type PIVSigner struct {
	mu     sync.Mutex
	signer *piv.Signer
	pin    *memguard.Enclave
	conn   *pcsc.Conn
	closed bool
}

var _ crypto.Signer = (*PIVSigner)(nil)

// NewPIVSignerFromTransport creates a PIVSigner over any piv.Transport
// (such as *pcsc.Conn or *pivtest.Card). pin may be empty if the slot does not
// require PIN verification.
func NewPIVSignerFromTransport[T piv.Transmitter](ctx context.Context, tr piv.Transport[T], slot piv.Slot, pin []byte) (*PIVSigner, error) {
	ps := &PIVSigner{}
	if len(pin) > 0 {
		pinCopy := append([]byte(nil), pin...)
		ps.pin = memguard.NewEnclave(pinCopy)
	}
	var opts []piv.Option
	if ps.pin != nil {
		opts = append(opts, piv.WithPIN(func(context.Context, piv.Reference) ([]byte, error) {
			ps.mu.Lock()
			defer ps.mu.Unlock()
			if ps.closed || ps.pin == nil {
				return nil, errors.New("keystore: PIV signer closed")
			}
			lb, err := ps.pin.Open()
			if err != nil {
				return nil, err
			}
			defer lb.Destroy()
			return append([]byte(nil), lb.Bytes()...), nil
		}))
	}
	s, err := piv.NewSigner(ctx, tr, slot, nil, opts...)
	if err != nil {
		return nil, fmt.Errorf("keystore: open PIV signer (slot %02x): %w", byte(slot), err)
	}
	ps.signer = s
	return ps, nil
}

// OpenPIVSigner opens a PC/SC reader matching readerHint (substring match;
// empty picks the first available reader) and creates a PIVSigner for slot.
func OpenPIVSigner(ctx context.Context, readerHint string, slot piv.Slot, pin []byte) (*PIVSigner, error) {
	readers, err := pcsc.ReadersContext(ctx)
	if err != nil || len(readers) == 0 {
		if err != nil {
			return nil, fmt.Errorf("keystore: list PC/SC readers: %w", err)
		}
		return nil, errors.New("keystore: no PC/SC smart card readers found")
	}
	var chosen pcsc.Reader
	var found bool
	hint := strings.ToLower(strings.TrimSpace(readerHint))
	for _, r := range readers {
		if hint == "" || strings.Contains(strings.ToLower(string(r)), hint) {
			chosen = r
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("keystore: no PC/SC reader matching %q", readerHint)
	}
	conn, err := chosen.Connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("keystore: connect PC/SC reader %q: %w", chosen, err)
	}
	ps, err := NewPIVSignerFromTransport(ctx, conn, slot, pin)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	ps.conn = conn
	return ps, nil
}

// Public returns the public key corresponding to the hardware-resident PIV slot.
func (p *PIVSigner) Public() crypto.PublicKey {
	return p.signer.Public()
}

// Sign performs an on-card signature operation using the PIV card.
func (p *PIVSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errors.New("keystore: PIV signer closed")
	}
	s := p.signer
	p.mu.Unlock()
	return s.Sign(rand, digest, opts)
}

// Close releases the underlying PIV signer, PC/SC connection, and clears the PIN enclave.
func (p *PIVSigner) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	p.pin = nil
	var err error
	if p.signer != nil {
		err = p.signer.Close()
	}
	if p.conn != nil {
		if cerr := p.conn.Close(); err == nil {
			err = cerr
		}
	}
	return err
}
