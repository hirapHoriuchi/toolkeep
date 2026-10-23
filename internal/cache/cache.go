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

// Publish sends a change notification on channel to every subscribed replica.
func (c *Cache) Publish(ctx context.Context, channel string) error {
	return c.client.Publish(ctx, channel, "changed").Err()
}

// Subscribe returns a channel that fires (coalesced) whenever a notification arrives on
// channel, until ctx ends. Delivery is best effort; callers should also poll.
func (c *Cache) Subscribe(ctx context.Context, channel string) <-chan struct{} {
	out := make(chan struct{}, 1)
	ps := c.client.Subscribe(ctx, channel)
	go func() {
		defer ps.Close()
		msgs := ps.Channel()
		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-msgs:
				if !ok {
					return
				}
				select {
				case out <- struct{}{}:
				default:
				}
			}
		}
	}()
	return out
}
