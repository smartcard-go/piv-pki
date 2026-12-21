package public

import (
	"crypto/sha256"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
)

const (
	ocspCacheTTL        = 60 * time.Second
	ocspCacheMaxEntries = 4096
)

// ocspCache wraps hashicorp/golang-lru/v2/expirable to provide an O(1) bounded
// LRU + TTL cache for signed OCSP responses, protecting /ocsp against CPU
// exhaustion floods without letting random-serial scans evict hot entries.
type ocspCache struct {
	lru *expirable.LRU[[32]byte, []byte]
}

func newOCSPCache() *ocspCache {
	return &ocspCache{
		lru: expirable.NewLRU[[32]byte, []byte](ocspCacheMaxEntries, nil, ocspCacheTTL),
	}
}

func (c *ocspCache) get(reqDER []byte, _ time.Time) ([]byte, bool) {
	return c.lru.Get(sha256.Sum256(reqDER))
}

func (c *ocspCache) put(reqDER, resp []byte, _ time.Time) {
	if len(resp) == 0 {
		return
	}
	c.lru.Add(sha256.Sum256(reqDER), append([]byte(nil), resp...))
}

func (c *ocspCache) purge() {
	c.lru.Purge()
}
