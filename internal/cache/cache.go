// Package cache provides a pluggable key-value byte cache interface with
// in-memory LRU (hashicorp/golang-lru/v2/expirable) and Redis (go-redis/v9)
// implementations.
package cache

import (
	"context"
	"time"
)

// Cache stores short-lived byte values (such as signed OCSP responses) with
// TTL expiration and bulk purge support.
type Cache interface {
	Get(ctx context.Context, key string) ([]byte, bool)
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	Delete(ctx context.Context, key string) error
	Purge(ctx context.Context) error
	Close() error
}
