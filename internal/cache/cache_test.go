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

func TestPublishSubscribe(t *testing.T) {
	url := os.Getenv("DRAWBRIDGE_TEST_CACHE_URL")
	if url == "" {
		t.Skip("DRAWBRIDGE_TEST_CACHE_URL not set")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	channel := "drawbridge:test:" + time.Now().Format(time.RFC3339Nano)
	notify := c.Subscribe(ctx, channel)
	// The subscription is established asynchronously; publish until it is seen.
	deadline := time.After(5 * time.Second)
	for {
		if err := c.Publish(ctx, channel); err != nil {
			t.Fatal(err)
		}
		select {
		case <-notify:
			return
		case <-time.After(100 * time.Millisecond):
		case <-deadline:
			t.Fatal("notification not received")
		}
	}
}
