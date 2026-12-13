package store_test

import (
	"errors"
	"testing"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
)

// connectClient gives the user an MCP client grant and returns its access token hash.
func connectClient(t *testing.T, s *store.Store, u store.User, c store.OAuthClient, grantID, name string) []byte {
	t.Helper()
	access := secret.Hash(name + "-access")
	g := store.Grant{ID: grantID, ClientID: c.ID, UserID: u.ID, Resource: "http://gw.test/mcp", Scope: "mcp"}
	if err := s.IssueTokens(ctx, g, access, secret.Hash(name+"-refresh"), time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupAccessToken(ctx, access); err != nil {
		t.Fatalf("fresh token: %v", err)
	}
	return access
}

// startAuthorization saves an authorization code for the user that has not been
// exchanged yet, as an MCP client in the middle of signing in would hold.
func startAuthorization(t *testing.T, s *store.Store, u store.User, c store.OAuthClient, name string) []byte {
	t.Helper()
	code := secret.Hash(name + "-code")
	in := store.AuthCode{ClientID: c.ID, UserID: u.ID, RedirectURI: "http://127.0.0.1/cb", CodeChallenge: "x", Resource: "http://gw.test/mcp"}
	if err := s.SaveCode(ctx, code, in, time.Minute); err != nil {
		t.Fatal(err)
	}
	return code
}

// issuePersonalToken gives the user a personal access token and returns its hash.
func issuePersonalToken(t *testing.T, s *store.Store, u store.User, name string) []byte {
	t.Helper()
	h := secret.Hash(name + "-personal")
	if _, err := s.CreatePersonalToken(ctx, u.ID, name, h, time.Hour, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupPersonalToken(ctx, h); err != nil {
		t.Fatalf("fresh personal token: %v", err)
	}
	return h
}

func TestPasswordChangesSignMCPClientsOut(t *testing.T) {
	s, u, c := oauthFixture(t)

	// Choosing a password through a link revokes existing grants, unused authorization
	// codes and personal tokens.
	access := connectClient(t, s, u, c, "00000000-0000-0000-0000-0000000000a1", "before-password")
	code := startAuthorization(t, s, u, c, "before-password")
	personal := issuePersonalToken(t, s, u, "before-password")
	link := secret.Hash("link")
	if err := s.IssuePasswordToken(ctx, u.ID, store.PasswordInvite, link, time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetPasswordWithToken(ctx, link, "hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupAccessToken(ctx, access); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("token survived a password change: %v", err)
	}
	if _, err := s.ConsumeCode(ctx, code); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("authorization code survived a password change: %v", err)
	}
	if _, err := s.LookupPersonalToken(ctx, personal); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("personal token survived a password change: %v", err)
	}

	// So does resetting the second factors.
	access = connectClient(t, s, u, c, "00000000-0000-0000-0000-0000000000a2", "before-factor-reset")
	code = startAuthorization(t, s, u, c, "before-factor-reset")
	personal = issuePersonalToken(t, s, u, "before-factor-reset")
	if err := s.ResetFactors(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupAccessToken(ctx, access); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("token survived a factor reset: %v", err)
	}
	if _, err := s.ConsumeCode(ctx, code); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("authorization code survived a factor reset: %v", err)
	}
	if _, err := s.LookupPersonalToken(ctx, personal); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("personal token survived a factor reset: %v", err)
	}

	// Another user's token is untouched.
	other, err := s.CreateUser(ctx, "dave@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	kept := issuePersonalToken(t, s, other, "bystander")
	if err := s.ResetFactors(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupPersonalToken(ctx, kept); err != nil {
		t.Errorf("another user's token was revoked: %v", err)
	}
}

func TestPasswordLinksAreThrottledAndSingleUse(t *testing.T) {
	s, u, _ := oauthFixture(t)
	first, second := secret.Hash("first"), secret.Hash("second")
	if err := s.IssuePasswordToken(ctx, u.ID, store.PasswordReset, first, time.Hour, time.Minute); err != nil {
		t.Fatal(err)
	}
	// Within the interval the earlier link stays and the new one is refused.
	if err := s.IssuePasswordToken(ctx, u.ID, store.PasswordReset, second, time.Hour, time.Minute); !errors.Is(err, store.ErrTooSoon) {
		t.Fatalf("second link at once: %v", err)
	}
	if _, err := s.PasswordLinkFor(ctx, first); err != nil {
		t.Errorf("earlier link lost: %v", err)
	}
	// Without an interval (an administrator's request) the new link replaces it.
	if err := s.IssuePasswordToken(ctx, u.ID, store.PasswordReset, second, time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PasswordLinkFor(ctx, first); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("replaced link still valid: %v", err)
	}
	if _, err := s.SetPasswordWithToken(ctx, second, "hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetPasswordWithToken(ctx, second, "hash"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("link used twice: %v", err)
	}

	// Expired links do nothing.
	expired := secret.Hash("expired")
	_ = s.IssuePasswordToken(ctx, u.ID, store.PasswordReset, expired, -time.Second, 0)
	if _, err := s.SetPasswordWithToken(ctx, expired, "hash"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expired link: %v", err)
	}
}
