package cache

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/smartcard-go/piv-pki/internal/tlsconfig"
)

const redisOpTimeout = 2 * time.Second

// Redis is a distributed Cache backed by github.com/redis/go-redis/v9.
// Keys are namespaced with Prefix so Purge safely unlinks only piv-pki keys.
type Redis struct {
	client     *redis.Client
	prefix     string
	defaultTTL time.Duration
}

var _ Cache = (*Redis)(nil)

// NewRedis parses a Redis connection URL (redis:// or rediss://), verifies
// connectivity with PING, and returns a Redis Cache.
func NewRedis(ctx context.Context, rawURL, prefix string, defaultTTL time.Duration) (*Redis, error) {
	opts, err := redis.ParseURL(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("cache: parse redis URL: %w", err)
	}
	if opts.TLSConfig != nil {
		// Upgrade rediss:// connections to TLS 1.3 + Go 1.27.5 PQC defaults.
		tlsCfg := tlsconfig.Client(false)
		tlsCfg.ServerName = opts.TLSConfig.ServerName
		opts.TLSConfig = tlsCfg
	}
	if prefix == "" {
		prefix = "piv-pki:"
	}
	if defaultTTL <= 0 {
		defaultTTL = 60 * time.Second
	}
	client := redis.NewClient(opts)
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := client.Ping(pingCtx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("cache: redis ping: %w", err)
	}
	return &Redis{
		client:     client,
		prefix:     prefix,
		defaultTTL: defaultTTL,
	}, nil
}

// Get retrieves key from Redis, returning (nil, false) on cache miss or transient error.
func (r *Redis) Get(ctx context.Context, key string) ([]byte, bool) {
	opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()
	val, err := r.client.Get(opCtx, r.prefix+key).Bytes()
	if err != nil {
		return nil, false
	}
	return val, true
}

// Set writes key to Redis with ttl (falling back to defaultTTL when ttl <= 0).
func (r *Redis) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = r.defaultTTL
	}
	opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()
	return r.client.Set(opCtx, r.prefix+key, value, ttl).Err()
}

// Delete removes key from Redis.
func (r *Redis) Delete(ctx context.Context, key string) error {
	opCtx, cancel := context.WithTimeout(ctx, redisOpTimeout)
	defer cancel()
	return r.client.Del(opCtx, r.prefix+key).Err()
}

// Purge scans and unlinks all keys under this cache's prefix without affecting
// unrelated keys in a shared Redis instance.
func (r *Redis) Purge(ctx context.Context) error {
	opCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var cursor uint64
	var errs []error
	pattern := r.prefix + "*"
	for {
		keys, next, err := r.client.Scan(opCtx, cursor, pattern, 200).Result()
		if err != nil {
			errs = append(errs, err)
			break
		}
		if len(keys) > 0 {
			if err := r.client.Unlink(opCtx, keys...).Err(); err != nil {
				errs = append(errs, err)
			}
		}
		cursor = next
		if cursor == 0 {
			break
		}
	}
	return errors.Join(errs...)
}

// Close closes the underlying Redis client pool.
func (r *Redis) Close() error {
	return r.client.Close()
}
