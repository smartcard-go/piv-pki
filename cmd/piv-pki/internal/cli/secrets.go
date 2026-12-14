package cli

import (
	"bytes"
	"os"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/piv"
)

func (a *App) prompter() termio.Prompter {
	p := a.Prompter
	if p.AskSecret == nil && p.AskConfirm == nil && p.IsTerminal == nil {
		return termio.NewPrompter()
	}
	if p.AskSecret == nil {
		p.AskSecret = termio.DefaultAskSecret
	}
	if p.AskConfirm == nil {
		p.AskConfirm = termio.DefaultAskConfirm
	}
	if p.IsTerminal == nil {
		p.IsTerminal = termio.DefaultIsTerminal
	}
	return p
}

// passphrases is where the keys' passphrases come from: PIV_PKI_PASSPHRASE,
// the same for every key, or else typed at the terminal, once a run for each
// key, and twice where confirm, as for a key being made. Call the returned
// cleanup function to zero cached passphrases when done.
func (a *App) passphrases(confirm bool) (lookup func(name string) ([]byte, error), cleanup func()) {
	typed := map[string][]byte{}
	cleanup = func() {
		for k, v := range typed {
			clear(v)
			delete(typed, k)
		}
	}
	lookup = func(name string) ([]byte, error) {
		if v, ok := os.LookupEnv("PIV_PKI_PASSPHRASE"); ok {
			return []byte(v), nil
		}
		if p, ok := typed[name]; ok {
			return bytes.Clone(p), nil
		}
		var (
			p   []byte
			err error
		)
		prompt := "Passphrase of " + name + ": "
		if confirm {
			p, err = a.prompter().NewSecret("PIV_PKI_PASSPHRASE", prompt)
		} else {
			p, err = a.prompter().Secret("PIV_PKI_PASSPHRASE", prompt)
		}
		if err != nil {
			return nil, err
		}
		if len(p) == 0 {
			return nil, clierr.Usage("an empty passphrase")
		}
		typed[name] = p
		return bytes.Clone(p), nil
	}
	return lookup, cleanup
}

// secret is the secret env holds, or else what is typed at the terminal,
// without echo, after prompt.
func (a *App) secret(env, prompt string) ([]byte, error) {
	if v, ok := os.LookupEnv(env); ok {
		return []byte(v), nil
	}
	b, err := a.prompter().Secret(env, prompt)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, clierr.Usage("nothing typed: set %s, or type it", env)
	}
	return b, nil
}

// pinSource is the card's PIN, PIV_PIN or asked for, once a run. Call the
// returned cleanup function to zero the cached PIN when done.
func (a *App) pinSource() (source func(piv.Reference) ([]byte, error), cleanup func()) {
	var kept []byte
	cleanup = func() {
		clear(kept)
		kept = nil
	}
	source = func(ref piv.Reference) ([]byte, error) {
		if kept == nil {
			p, err := a.secret("PIV_PIN", "The card's PIN ("+ref.String()+"): ")
			if err != nil {
				return nil, err
			}
			kept = p
		}
		return bytes.Clone(kept), nil
	}
	return source, cleanup
}
