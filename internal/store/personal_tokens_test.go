package store_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/testutil/testdb"
)

func TestPersonalTokenLifecycle(t *testing.T) {
	s := testdb.New(t)
	u, err := s.CreateUser(ctx, "dora@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	h := secret.Hash("pt-1")
	created, err := s.CreatePersonalToken(ctx, u.ID, "laptop", h, time.Hour, 5)
	if err != nil {
		t.Fatal(err)
	}
	if created.UserID != u.ID || created.Name != "laptop" || created.LastUsedAt != nil ||
		created.ExpiresAt.Sub(created.CreatedAt) != time.Hour {
		t.Fatalf("created = %+v", created)
	}

	got, err := s.LookupPersonalToken(ctx, h)
	if err != nil || got.ID != created.ID {
		t.Fatalf("lookup = %+v, %v", got, err)
	}
	if err := s.TouchPersonalToken(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	list, err := s.PersonalTokens(ctx, u.ID)
	if err != nil || len(list) != 1 || list[0].LastUsedAt == nil {
		t.Fatalf("list = %+v, %v", list, err)
	}

	// Disabling the owner stops the token at once; enabling restores it.
	_ = s.SetUserDisabled(ctx, u.ID, true)
	if _, err := s.LookupPersonalToken(ctx, h); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("token of a disabled user: %v", err)
	}
	_ = s.SetUserDisabled(ctx, u.ID, false)

	other, _ := s.CreateUser(ctx, "erin@example.com", "")
	if err := s.DeletePersonalToken(ctx, other.ID, created.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("another user revoked the token: %v", err)
	}
	if err := s.DeletePersonalToken(ctx, u.ID, "not-a-uuid"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("malformed id: %v", err)
	}
	if err := s.DeletePersonalToken(ctx, u.ID, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupPersonalToken(ctx, h); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("revoked token: %v", err)
	}
}

func TestExpiredPersonalTokenIsRejectedAndCleanedUp(t *testing.T) {
	s := testdb.New(t)
	u, _ := s.CreateUser(ctx, "finn@example.com", "")
	h := secret.Hash("pt-old")
	if _, err := s.CreatePersonalToken(ctx, u.ID, "old", h, -2*24*time.Hour, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupPersonalToken(ctx, h); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expired token: %v", err)
	}
	if err := s.DeleteExpired(ctx); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.PersonalTokens(ctx, u.ID); len(list) != 0 {
		t.Errorf("expired token kept: %+v", list)
	}
}

func TestPersonalTokenLimitAndEligibility(t *testing.T) {
	s := testdb.New(t)
	u, _ := s.CreateUser(ctx, "gwen@example.com", "")
	const limit = 3
	var wg sync.WaitGroup
	errs := make(chan error, 2*limit)
	for i := range 2 * limit {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.CreatePersonalToken(ctx, u.ID, "t", secret.Hash(string(rune('a'+i))), time.Hour, limit)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	ok := 0
	for err := range errs {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, store.ErrTokenLimit):
			t.Errorf("unexpected error: %v", err)
		}
	}
	if ok != limit {
		t.Errorf("%d tokens created concurrently, want %d", ok, limit)
	}

	_ = s.SetUserDisabled(ctx, u.ID, true)
	if _, err := s.CreatePersonalToken(ctx, u.ID, "t", secret.Hash("disabled"), time.Hour, 100); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("disabled user created a token: %v", err)
	}

	setup := secret.NewToken()
	_ = s.SetSetupToken(ctx, secret.Hash(setup))
	root, err := s.CreateRoot(ctx, secret.Hash(setup), "root@example.com", "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePersonalToken(ctx, root.ID, "t", secret.Hash("root"), time.Hour, 100); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("root created a token: %v", err)
	}
}
