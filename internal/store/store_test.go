package store

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"
)

// TestMigrateIsIdempotent needs a real database; it runs in the compose test service.
func TestMigrateIsIdempotent(t *testing.T) {
	url := os.Getenv("DRAWBRIDGE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("DRAWBRIDGE_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	s, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for range 2 {
		if err := s.Migrate(ctx, logger); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Check(ctx); err != nil {
		t.Fatal(err)
	}
}
