package cache

import (
	"context"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
)

// Memory is a thread-safe in-memory LRU + TTL Cache backed by
// github.com/hashicorp/golang-lru/v2/expirable.
type Memory struct {
	lru *expirable.LRU[string, []byte]
}

var _ Cache = (*Memory)(nil)

// NewMemory creates a bounded in-memory LRU cache. maxEntries <= 0 defaults to
// 4096; defaultTTL <= 0 defaults to 60s.
func NewMemory(maxEntries int, defaultTTL time.Duration) *Memory {
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	if defaultTTL <= 0 {
		defaultTTL = 60 * time.Second
	}
	return &Memory{
		lru: expirable.NewLRU[string, []byte](maxEntries, nil, defaultTTL),
	}
}

// Get returns a defensive copy of the cached value if present and unexpired.
func (m *Memory) Get(_ context.Context, key string) ([]byte, bool) {
	v, ok := m.lru.Get(key)
	if !ok {
		return nil, false
	}
	return append([]byte(nil), v...), true
}

// Set stores a defensive copy of value under key.
func (m *Memory) Set(_ context.Context, key string, value []byte, _ time.Duration) error {
	m.lru.Add(key, append([]byte(nil), value...))
	return nil
}

// Delete removes key from the cache.
func (m *Memory) Delete(_ context.Context, key string) error {
	m.lru.Remove(key)
	return nil
}

// Purge evicts all entries from the cache.
func (m *Memory) Purge(_ context.Context) error {
	m.lru.Purge()
	return nil
}

// Close purges the cache and releases memory.
func (m *Memory) Close() error {
	m.lru.Purge()
	return nil
}
