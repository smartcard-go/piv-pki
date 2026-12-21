package public

import (
	"crypto/sha256"
	"sync"
	"time"
)

const (
	ocspCacheTTL        = 60 * time.Second
	ocspCacheMaxEntries = 4096
)

type ocspCacheEntry struct {
	resp      []byte
	expiresAt time.Time
}

// ocspCache is a bounded, concurrency-safe TTL cache for signed OCSP responses
// to protect the public /ocsp responder against CPU exhaustion floods.
type ocspCache struct {
	mu      sync.RWMutex
	entries map[[32]byte]ocspCacheEntry
}

func newOCSPCache() *ocspCache {
	return &ocspCache{entries: make(map[[32]byte]ocspCacheEntry)}
}

func (c *ocspCache) get(reqDER []byte, now time.Time) ([]byte, bool) {
	key := sha256.Sum256(reqDER)
	c.mu.RLock()
	ent, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || now.After(ent.expiresAt) {
		return nil, false
	}
	return ent.resp, true
}

func (c *ocspCache) put(reqDER, resp []byte, now time.Time) {
	if len(resp) == 0 {
		return
	}
	key := sha256.Sum256(reqDER)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= ocspCacheMaxEntries {
		for k, v := range c.entries {
			if now.After(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= ocspCacheMaxEntries {
			clear(c.entries)
		}
	}
	c.entries[key] = ocspCacheEntry{
		resp:      append([]byte(nil), resp...),
		expiresAt: now.Add(ocspCacheTTL),
	}
}
