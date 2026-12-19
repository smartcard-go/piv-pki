// Package acme implements an embedded RFC 8555 ACME server backed by
// piv-pki's CA engine and SQLite database.
package acme

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

type nonceStore struct {
	mu     sync.Mutex
	nonces map[string]time.Time
	ttl    time.Duration
}

func newNonceStore() *nonceStore {
	return &nonceStore{
		nonces: make(map[string]time.Time),
		ttl:    15 * time.Minute,
	}
}

func (n *nonceStore) issue() string {
	var b [24]byte
	_, _ = rand.Read(b[:])
	tok := base64.RawURLEncoding.EncodeToString(b[:])

	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.nonces) > 10000 {
		for k, exp := range n.nonces {
			if now.After(exp) {
				delete(n.nonces, k)
			}
		}
	}
	n.nonces[tok] = now.Add(n.ttl)
	return tok
}

func (n *nonceStore) consume(tok string) bool {
	if tok == "" {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	exp, ok := n.nonces[tok]
	if !ok {
		return false
	}
	delete(n.nonces, tok)
	return time.Now().Before(exp)
}
