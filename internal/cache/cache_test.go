package cache

import (
	"context"
	"net"
	"os"
	"testing"
	"time"
)

func TestOpenAndCheck(t *testing.T) {
	url := os.Getenv("DRAWBRIDGE_TEST_CACHE_URL")
	if url == "" {
		t.Skip("DRAWBRIDGE_TEST_CACHE_URL not set")
	}
	ctx := context.Background()
	c, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Check(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestCheckHonoursDeadline uses a server that accepts connections but never answers.
func TestCheckHonoursDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
		}
	}()

	const deadline = 200 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()

	start := time.Now()
	_, err = Open(ctx, "redis://"+ln.Addr().String())
	if err == nil {
		t.Fatal("expected error from silent server")
	}
	// go-redis' own read timeout is 3s; returning well before it proves the context is honoured.
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("Open took %v, want about %v", elapsed, deadline)
	}
}
