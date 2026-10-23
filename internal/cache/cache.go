// Package cache connects to Valkey (or any Redis-compatible server).
package cache

import (
	"context"
	"fmt"

	"github.com/redis/go-redis/v9"
)

// Cache wraps the Valkey/Redis client.
type Cache struct {
	client *redis.Client
}

// Open parses a redis:// or rediss:// URL and verifies the connection.
func Open(ctx context.Context, url string) (*Cache, error) {
	opts, err := redis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("cache: %w", err)
	}
	// Without this, go-redis ignores context deadlines for socket I/O and waits for its own
	// read timeout instead, so a hung server would stall callers such as /readyz.
	opts.ContextTimeoutEnabled = true
	client := redis.NewClient(opts)
	if err := client.Ping(ctx).Err(); err != nil {
		client.Close()
		return nil, fmt.Errorf("cache: %w", err)
	}
	return &Cache{client: client}, nil
}

// Close releases the connection pool.
func (c *Cache) Close() error { return c.client.Close() }

// Check reports whether the cache is reachable.
func (c *Cache) Check(ctx context.Context) error { return c.client.Ping(ctx).Err() }
