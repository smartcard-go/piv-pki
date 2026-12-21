package public

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/smartcard-go/piv-pki/internal/cache"
)

const (
	ocspCacheTTL        = 60 * time.Second
	ocspCacheMaxEntries = 4096
)

// ocspCache adapts cache.Cache (in-memory LRU or Redis) for signed OCSP responses.
type ocspCache struct {
	store cache.Cache
}

func newOCSPCache(store cache.Cache) *ocspCache {
	if store == nil {
		store = cache.NewMemory(ocspCacheMaxEntries, ocspCacheTTL)
	}
	return &ocspCache{store: store}
}

func ocspCacheKey(reqDER []byte) string {
	sum := sha256.Sum256(reqDER)
	return hex.EncodeToString(sum[:])
}

func (c *ocspCache) get(ctx context.Context, reqDER []byte) ([]byte, bool) {
	return c.store.Get(ctx, ocspCacheKey(reqDER))
}

func (c *ocspCache) put(ctx context.Context, reqDER, resp []byte) {
	if len(resp) == 0 {
		return
	}
	_ = c.store.Set(ctx, ocspCacheKey(reqDER), resp, ocspCacheTTL)
}

func (c *ocspCache) purge(ctx context.Context) {
	_ = c.store.Purge(ctx)
}
