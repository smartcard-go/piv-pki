package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/smartcard-go/piv"
	"golang.org/x/term"
)

// passphrases is where the keys' passphrases come from: PIV_PKI_PASSPHRASE,
// the same for every key, or else typed at the terminal, once a run for each
// key, and twice where confirm, as for a key being made. Call the returned
// cleanup function to zero cached passphrases when done.
func (a *App) passphrases(confirm bool) (func(name string) ([]byte, error), func()) {
	typed := map[string][]byte{}
	cleanup := func() {
		for k, v := range typed {
			clear(v)
			delete(typed, k)
		}
	}
	fn := func(name string) ([]byte, error) {
		if v, ok := os.LookupEnv("PIV_PKI_PASSPHRASE"); ok {
			return []byte(v), nil
		}
		if p, ok := typed[name]; ok {
			return bytes.Clone(p), nil
		}
		fd := int(os.Stdin.Fd())
		if !term.IsTerminal(fd) {
			return nil, fmt.Errorf("the passphrase of %s: no terminal to ask at; set PIV_PKI_PASSPHRASE", name)
		}
		ask := func(prompt string) ([]byte, error) {
			_, _ = fmt.Fprint(a.Err, prompt)
			p, err := term.ReadPassword(fd)
			_, _ = fmt.Fprintln(a.Err)
			return p, err
		}
		p, err := ask("Passphrase of " + name + ": ")
		if err != nil {
			return nil, err
		}
		if len(p) == 0 {
			return nil, errors.New("an empty passphrase")
		}
		if confirm {
			again, err := ask("Again: ")
			if err != nil {
				clear(p)
				return nil, err
			}
			defer clear(again)
			if !bytes.Equal(p, again) {
				clear(p)
				return nil, fmt.Errorf("the passphrases of %s differ", name)
			}
		}
		typed[name] = p
		return bytes.Clone(p), nil
	}
	return fn, cleanup
}

// secret is the secret env holds, or else what is typed at the terminal,
// without echo, after prompt.
func (a *App) secret(env, prompt string) ([]byte, error) {
	if v, ok := os.LookupEnv(env); ok {
		return []byte(v), nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, fmt.Errorf("no terminal to ask at: set %s", env)
	}
	_, _ = fmt.Fprint(a.Err, prompt)
	b, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(a.Err)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("nothing typed: set %s, or type it", env)
	}
	return b, nil
}

// pinSource is the card's PIN, PIV_PIN or asked for, once a run. Call the
// returned cleanup function to zero the cached PIN when done.
func (a *App) pinSource() (func(piv.Reference) ([]byte, error), func()) {
	var kept []byte
	cleanup := func() {
		clear(kept)
		kept = nil
	}
	fn := func(ref piv.Reference) ([]byte, error) {
		if kept == nil {
			p, err := a.secret("PIV_PIN", "The card's PIN ("+ref.String()+"): ")
			if err != nil {
				return nil, err
			}
			kept = p
		}
		return bytes.Clone(kept), nil
	}
	return fn, cleanup
}
