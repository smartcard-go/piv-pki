package cache

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

func runCacheSuite(t *testing.T, c Cache) {
	t.Helper()
	ctx := context.Background()

	if _, ok := c.Get(ctx, "missing"); ok {
		t.Fatal("expected cache miss for unknown key")
	}
	want := []byte("signed-ocsp-payload")
	if err := c.Set(ctx, "k1", want, 5*time.Second); err != nil {
		t.Fatalf("Set k1: %v", err)
	}
	got, ok := c.Get(ctx, "k1")
	if !ok || !bytes.Equal(got, want) {
		t.Fatalf("Get k1 = (%q, %v), want (%q, true)", got, ok, want)
	}

	if err := c.Set(ctx, "k2", []byte("second"), 5*time.Second); err != nil {
		t.Fatalf("Set k2: %v", err)
	}
	if err := c.Delete(ctx, "k1"); err != nil {
		t.Fatalf("Delete k1: %v", err)
	}
	if _, ok := c.Get(ctx, "k1"); ok {
		t.Fatal("expected k1 to be deleted")
	}
	if _, ok := c.Get(ctx, "k2"); !ok {
		t.Fatal("expected k2 to still exist after deleting k1")
	}

	if err := c.Purge(ctx); err != nil {
		t.Fatalf("Purge: %v", err)
	}
	if _, ok := c.Get(ctx, "k2"); ok {
		t.Fatal("expected k2 to be evicted after Purge")
	}
}

func TestMemoryCache(t *testing.T) {
	c := NewMemory(64, 5*time.Second)
	t.Cleanup(func() { _ = c.Close() })
	runCacheSuite(t, c)
}

func TestRedisCache(t *testing.T) {
	mr := miniredis.RunT(t)
	ctx := context.Background()

	// Seed an unrelated key to verify Purge only removes prefixed keys.
	if err := mr.Set("other:keep", "safe"); err != nil {
		t.Fatal(err)
	}

	c, err := NewRedis(ctx, "redis://"+mr.Addr()+"/0", "piv-pki:test:", 5*time.Second)
	if err != nil {
		t.Fatalf("NewRedis: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	runCacheSuite(t, c)

	if v, err := mr.Get("other:keep"); err != nil || v != "safe" {
		t.Fatalf("unrelated key was affected by Purge: val=%q err=%v", v, err)
	}
}
