package store_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"drawbridge/internal/secret"
	"drawbridge/internal/store"
	"drawbridge/internal/testutil/testdb"
)

var ctx = context.Background()

func TestUsersAreUniqueByEmailIgnoringCase(t *testing.T) {
	s := testdb.New(t)
	u, err := s.CreateUser(ctx, "Alice@example.com", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, "alice@EXAMPLE.com", ""); !errors.Is(err, store.ErrConflict) {
		t.Errorf("duplicate e-mail: %v", err)
	}
	got, err := s.UserByEmail(ctx, "ALICE@example.com")
	if err != nil || got.ID != u.ID {
		t.Errorf("UserByEmail = %+v, %v", got, err)
	}
	if _, err := s.UserByEmail(ctx, "nobody@example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing user: %v", err)
	}
}

func TestCreateRootConsumesSetupToken(t *testing.T) {
	s := testdb.New(t)
	token := secret.NewToken()
	if err := s.SetSetupToken(ctx, secret.Hash(token)); err != nil {
		t.Fatal(err)
	}

	if _, err := s.CreateRoot(ctx, secret.Hash("wrong"), "root@example.com", "hash"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("wrong token: %v", err)
	}

	// Only one of many concurrent setups may win.
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for range 8 {
		wg.Go(func() {
			if _, err := s.CreateRoot(ctx, secret.Hash(token), "root@example.com", "hash"); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if wins != 1 {
		t.Errorf("%d setups succeeded, want 1", wins)
	}
	if ok, _ := s.RootExists(ctx); !ok {
		t.Error("root missing")
	}
	if _, err := s.CreateRoot(ctx, secret.Hash(token), "other@example.com", "hash"); !errors.Is(err, store.ErrSetupDone) {
		t.Errorf("second setup: %v", err)
	}
}

func newRoot(t *testing.T, s *store.Store) store.User {
	t.Helper()
	token := secret.NewToken()
	if err := s.SetSetupToken(ctx, secret.Hash(token)); err != nil {
		t.Fatal(err)
	}
	u, err := s.CreateRoot(ctx, secret.Hash(token), "root@example.com", "hash")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRootLockout(t *testing.T) {
	s := testdb.New(t)
	root := newRoot(t, s)
	for range 3 {
		if err := s.RecordRootLogin(ctx, root.ID, false, 3, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	c, err := s.RootCredential(ctx, root.ID)
	if err != nil {
		t.Fatal(err)
	}
	if c.LockedUntil == nil || time.Until(*c.LockedUntil) < 50*time.Minute {
		t.Errorf("not locked after 3 failures: %+v", c)
	}
	if err := s.RecordRootLogin(ctx, root.ID, true, 3, time.Hour); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.RootCredential(ctx, root.ID); c.LockedUntil != nil || c.FailedAttempts != 0 {
		t.Errorf("success did not reset lockout: %+v", c)
	}
}

func TestDisableUserEndsAccess(t *testing.T) {
	s := testdb.New(t)
	u, _ := s.CreateUser(ctx, "bob@example.com", "")
	session := secret.Hash("session")
	if err := s.CreateSession(ctx, session, u.ID, false, time.Hour); err != nil {
		t.Fatal(err)
	}
	client := store.OAuthClient{ID: "client-1", Kind: store.ClientDCR, RedirectURIs: []string{"http://127.0.0.1/cb"}, Metadata: []byte(`{}`)}
	if err := s.SaveClient(ctx, client); err != nil {
		t.Fatal(err)
	}
	access := secret.Hash("access")
	g := store.Grant{FamilyID: "00000000-0000-0000-0000-000000000001", ClientID: client.ID, UserID: u.ID, Resource: "http://gw.test/mcp"}
	if err := s.IssueTokens(ctx, g, access, secret.Hash("refresh"), time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}

	if err := s.SetUserDisabled(ctx, u.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, session); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("session survived disable: %v", err)
	}
	if _, err := s.LookupAccessToken(ctx, access); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("token survived disable: %v", err)
	}
	// Re-enabling does not resurrect revoked tokens.
	if err := s.SetUserDisabled(ctx, u.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupAccessToken(ctx, access); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("token came back after re-enable: %v", err)
	}
}

func TestRootCannotBeDisabled(t *testing.T) {
	s := testdb.New(t)
	root := newRoot(t, s)
	if err := s.SetUserDisabled(ctx, root.ID, true); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("disabling root: %v", err)
	}
}

func TestCompleteMFARotatesSession(t *testing.T) {
	s := testdb.New(t)
	root := newRoot(t, s)
	pending, full := secret.Hash("pending"), secret.Hash("full")
	if err := s.CreateSession(ctx, pending, root.ID, true, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteMFA(ctx, pending, full, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, pending); !errors.Is(err, store.ErrNotFound) {
		t.Error("pending session token still valid")
	}
	if sess, err := s.Session(ctx, full); err != nil || sess.MFAPending {
		t.Errorf("full session = %+v, %v", sess, err)
	}
	if err := s.CompleteMFA(ctx, full, secret.Hash("again"), time.Hour); !errors.Is(err, store.ErrNotFound) {
		t.Error("a completed session must not be completable again")
	}
}

func TestEmailOTP(t *testing.T) {
	s := testdb.New(t)
	root := newRoot(t, s)
	code := secret.Hash("123456")
	if err := s.SetEmailOTP(ctx, root.ID, code, time.Minute); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.CheckEmailOTP(ctx, root.ID, secret.Hash("000000"), 3); ok {
		t.Error("wrong code accepted")
	}
	if ok, _ := s.CheckEmailOTP(ctx, root.ID, code, 3); !ok {
		t.Error("right code rejected")
	}
	if ok, _ := s.CheckEmailOTP(ctx, root.ID, code, 3); ok {
		t.Error("code accepted twice")
	}

	// Too many wrong guesses discard the code.
	_ = s.SetEmailOTP(ctx, root.ID, code, time.Minute)
	for range 3 {
		_, _ = s.CheckEmailOTP(ctx, root.ID, secret.Hash("000000"), 3)
	}
	if ok, _ := s.CheckEmailOTP(ctx, root.ID, code, 3); ok {
		t.Error("code still valid after too many attempts")
	}
}

func TestFactors(t *testing.T) {
	s := testdb.New(t)
	root := newRoot(t, s)
	email, err := s.AddFactor(ctx, root.ID, store.FactorEmailOTP, "mail", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFactor(ctx, root.ID, store.FactorEmailOTP, "again", nil, nil); !errors.Is(err, store.ErrConflict) {
		t.Errorf("second e-mail factor: %v", err)
	}
	totp, err := s.AddFactor(ctx, root.ID, store.FactorTOTP, "app", func(id string) []byte { return []byte("sealed:" + id) }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(totp.Secret) != "sealed:"+totp.ID {
		t.Errorf("secret not bound to row: %q", totp.Secret)
	}
	if err := s.DeleteFactor(ctx, root.ID, email.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteFactor(ctx, root.ID, totp.ID); !errors.Is(err, store.ErrLastFactor) {
		t.Errorf("deleting last factor: %v", err)
	}
}
