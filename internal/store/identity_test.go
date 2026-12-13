package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/testutil/testdb"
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
	if ok, _ := s.SetupTokenMatches(ctx, secret.Hash(token)); !ok {
		t.Error("pending token does not match")
	}
	if ok, _ := s.SetupTokenMatches(ctx, secret.Hash("wrong")); ok {
		t.Error("wrong token matches")
	}
	if _, err := s.CreateRoot(ctx, secret.Hash("wrong"), "root@example.com", "hash"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("wrong token: %v", err)
	}

	// Only one of many concurrent setups may win.
	var wg sync.WaitGroup
	var wins atomic.Int32
	for range 8 {
		wg.Go(func() {
			if _, err := s.CreateRoot(ctx, secret.Hash(token), "root@example.com", "hash"); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Errorf("%d setups succeeded, want 1", wins.Load())
	}
	if ok, _ := s.RootExists(ctx); !ok {
		t.Error("root missing")
	}
	if _, err := s.CreateRoot(ctx, secret.Hash(token), "other@example.com", "hash"); !errors.Is(err, store.ErrSetupDone) {
		t.Errorf("second setup: %v", err)
	}
	if ok, _ := s.SetupTokenMatches(ctx, secret.Hash(token)); ok {
		t.Error("token still matches after setup")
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

var testLockout = store.Lockout{Max: 3, For: time.Hour}

func TestLockoutsAreIndependent(t *testing.T) {
	s := testdb.New(t)
	root := newRoot(t, s)
	for range 3 {
		if err := s.RecordMFAFailure(ctx, root.ID, testLockout); err != nil {
			t.Fatal(err)
		}
	}
	c, _ := s.PasswordCredential(ctx, root.ID)
	if c.MFALockedUntil == nil || time.Until(*c.MFALockedUntil) < 50*time.Minute || c.LockedUntil != nil {
		t.Fatalf("after 3 code failures: %+v", c)
	}
	// A correct password must not lift the second-factor lockout.
	if err := s.ResetPasswordFailures(ctx, root.ID); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.PasswordCredential(ctx, root.ID); c.MFALockedUntil == nil {
		t.Error("password success cleared the second-factor lockout")
	}
	for range 3 {
		_ = s.RecordPasswordFailure(ctx, root.ID, testLockout)
	}
	if c, _ := s.PasswordCredential(ctx, root.ID); c.LockedUntil == nil {
		t.Error("password lockout not applied")
	}
	if err := s.ResetAllFailures(ctx, root.ID); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.PasswordCredential(ctx, root.ID); c.LockedUntil != nil || c.MFALockedUntil != nil {
		t.Errorf("full sign-in did not clear lockouts: %+v", c)
	}
}

func TestDisableUserEndsAccess(t *testing.T) {
	s := testdb.New(t)
	u, _ := s.CreateUser(ctx, "bob@example.com", "")
	session := secret.Hash("session")
	if err := s.CreateSession(ctx, session, u.ID, store.SessionAuthenticated, time.Hour); err != nil {
		t.Fatal(err)
	}
	client := store.OAuthClient{ID: "client-1", Kind: store.ClientDCR, RedirectURIs: []string{"http://127.0.0.1/cb"}, Metadata: []byte(`{}`)}
	if err := s.SaveClient(ctx, client); err != nil {
		t.Fatal(err)
	}
	access := secret.Hash("access")
	g := store.Grant{ID: "00000000-0000-0000-0000-000000000001", ClientID: client.ID, UserID: u.ID, Resource: "http://gw.test/mcp"}
	if err := s.IssueTokens(ctx, g, access, secret.Hash("refresh"), time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}
	code := secret.Hash("code")
	if err := s.SaveCode(ctx, code, store.AuthCode{ClientID: client.ID, UserID: u.ID, RedirectURI: "http://127.0.0.1/cb", CodeChallenge: "x", Resource: "http://gw.test/mcp"}, time.Minute); err != nil {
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
	// Re-enabling does not resurrect revoked grants.
	if err := s.SetUserDisabled(ctx, u.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupAccessToken(ctx, access); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("token came back after re-enable: %v", err)
	}
	// Nor can a code issued before the user was disabled be exchanged now.
	if _, err := s.ConsumeCode(ctx, code); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("authorization code survived disable: %v", err)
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
	if err := s.CreateSession(ctx, pending, root.ID, store.SessionPendingMFA, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteMFA(ctx, pending, full, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, pending); !errors.Is(err, store.ErrNotFound) {
		t.Error("pending session token still valid")
	}
	sess, err := s.Session(ctx, full)
	if err != nil || sess.State != store.SessionAuthenticated || sess.MFAVerifiedAt == nil {
		t.Errorf("full session = %+v, %v", sess, err)
	}
	if err := s.CompleteMFA(ctx, full, secret.Hash("again"), time.Hour); !errors.Is(err, store.ErrNotFound) {
		t.Error("an authenticated session must not be completable again")
	}
}

func TestCompleteEnrollmentEndsOtherEnrollmentSessions(t *testing.T) {
	s := testdb.New(t)
	root := newRoot(t, s)
	mine, other, done := secret.Hash("mine"), secret.Hash("other"), secret.Hash("done")
	_ = s.CreateSession(ctx, mine, root.ID, store.SessionEnrollment, time.Hour)
	_ = s.CreateSession(ctx, other, root.ID, store.SessionEnrollment, time.Hour)
	if err := s.CompleteEnrollment(ctx, mine, done, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, other); !errors.Is(err, store.ErrNotFound) {
		t.Error("an enrollment session obtained with the password alone survived")
	}
	if sess, err := s.Session(ctx, done); err != nil || sess.State != store.SessionAuthenticated {
		t.Errorf("upgraded session = %+v, %v", sess, err)
	}
}

func TestCeremoniesAreSingleUseAndSessionBound(t *testing.T) {
	s := testdb.New(t)
	id, sess := secret.Hash("ceremony"), secret.Hash("session")
	if err := s.SaveCeremony(ctx, id, sess, "webauthn_login", []byte(`{"x":1}`), time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeCeremony(ctx, id, secret.Hash("another session"), "webauthn_login"); !errors.Is(err, store.ErrNotFound) {
		t.Error("ceremony consumed from another session")
	}
	if _, err := s.ConsumeCeremony(ctx, id, sess, "webauthn_register"); !errors.Is(err, store.ErrNotFound) {
		t.Error("ceremony consumed for another purpose")
	}
	if data, err := s.ConsumeCeremony(ctx, id, sess, "webauthn_login"); err != nil || string(data) != `{"x": 1}` {
		t.Errorf("consume = %s, %v", data, err)
	}
	if _, err := s.ConsumeCeremony(ctx, id, sess, "webauthn_login"); !errors.Is(err, store.ErrNotFound) {
		t.Error("ceremony consumed twice")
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
	totp, err := s.AddFactor(ctx, root.ID, store.FactorTOTP, "app", func(id string) []byte { return []byte("sealed:" + id) }, json.RawMessage(`{"last_counter":0}`))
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

func TestAdvanceTOTPAcceptsEachStepOnce(t *testing.T) {
	s := testdb.New(t)
	root := newRoot(t, s)
	f, err := s.AddFactor(ctx, root.ID, store.FactorTOTP, "app", nil, json.RawMessage(`{"last_counter":100}`))
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.AdvanceTOTP(ctx, f.ID, 100, json.RawMessage(`{"last_counter":100}`)); ok {
		t.Error("an already used step was accepted")
	}
	var wg sync.WaitGroup
	var wins atomic.Int32
	for range 8 {
		wg.Go(func() {
			if ok, err := s.AdvanceTOTP(ctx, f.ID, 101, json.RawMessage(`{"last_counter":101}`)); err == nil && ok {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Errorf("step 101 accepted %d times, want once", wins.Load())
	}
}

func TestIdentityLinking(t *testing.T) {
	s := testdb.New(t)
	u, _ := s.CreateUser(ctx, "dora@example.com", "")
	other, _ := s.CreateUser(ctx, "eve@example.com", "")
	const iss = "https://idp.test"
	if err := s.LinkIdentity(ctx, u.ID, iss, "sub-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkIdentity(ctx, u.ID, iss, "sub-1"); err != nil {
		t.Errorf("relinking the same account: %v", err)
	}
	if err := s.LinkIdentity(ctx, u.ID, iss, "sub-2"); !errors.Is(err, store.ErrIdentityMismatch) {
		t.Errorf("a second account for the same user: %v", err)
	}
	if err := s.LinkIdentity(ctx, other.ID, iss, "sub-1"); !errors.Is(err, store.ErrConflict) {
		t.Errorf("one account for two users: %v", err)
	}
	if got, err := s.UserByIdentity(ctx, iss, "sub-1"); err != nil || got.ID != u.ID {
		t.Errorf("UserByIdentity = %+v, %v", got, err)
	}
	if err := s.UnlinkIdentities(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserByIdentity(ctx, iss, "sub-1"); !errors.Is(err, store.ErrNotFound) {
		t.Error("identity survived unlink")
	}
}

func TestResetRoot(t *testing.T) {
	s := testdb.New(t)
	root := newRoot(t, s)
	_, _ = s.AddFactor(ctx, root.ID, store.FactorEmailOTP, "mail", nil, nil)
	sess := secret.Hash("s")
	_ = s.CreateSession(ctx, sess, root.ID, store.SessionAuthenticated, time.Hour)
	for range 3 {
		_ = s.RecordMFAFailure(ctx, root.ID, testLockout)
	}
	if _, err := s.ResetRoot(ctx, "new-hash", true); err != nil {
		t.Fatal(err)
	}
	c, _ := s.PasswordCredential(ctx, root.ID)
	if c.PasswordHash != "new-hash" || c.MFALockedUntil != nil {
		t.Errorf("credential after reset: %+v", c)
	}
	if _, err := s.Session(ctx, sess); !errors.Is(err, store.ErrNotFound) {
		t.Error("session survived reset")
	}
	if f, _ := s.Factors(ctx, root.ID); len(f) != 0 {
		t.Errorf("factors survived reset: %d", len(f))
	}
}
