package tokens_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/hirapHoriuchi/toolkeep/internal/oauthserver"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/testutil/testdb"
	"github.com/hirapHoriuchi/toolkeep/internal/tokens"
	"github.com/hirapHoriuchi/toolkeep/internal/ui"
	"github.com/hirapHoriuchi/toolkeep/internal/webauth"
)

var ctx = context.Background()

const day = 24 * time.Hour

var tokenPattern = regexp.MustCompile(`^tkp_[A-Za-z0-9_-]{43}$`)

type env struct {
	t     *testing.T
	db    *store.Store
	svc   *tokens.Service
	oauth *oauthserver.Server
}

func newEnv(t *testing.T, maxAge time.Duration) *env {
	t.Helper()
	db := testdb.New(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	box, _ := secret.NewBox(bytes.Repeat([]byte{4}, secret.KeySize))
	pages, _ := ui.New(logger)
	public, _ := url.Parse("https://gateway.example.com")
	web, err := webauth.New(webauth.Options{Store: db, Box: box, UI: pages, PublicURL: public, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	svc := tokens.New(tokens.Options{Store: db, MCPURL: public.String() + "/mcp", MaxAge: maxAge, Logger: logger})
	oauth := oauthserver.New(oauthserver.Options{Store: db, UI: pages, Auth: web, PublicURL: public, MCPPath: "/mcp", Logger: logger, PersonalTokens: svc})
	return &env{t: t, db: db, svc: svc, oauth: oauth}
}

func (e *env) user(email string) store.User {
	e.t.Helper()
	u, err := e.db.CreateUser(ctx, email, "")
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func TestIssueUseAndRevoke(t *testing.T) {
	e := newEnv(t, 90*day)
	u := e.user("ann@example.com")

	if got := e.svc.Days(); !slices.Equal(got, []int{7, 30, 90}) {
		t.Errorf("days = %v", got)
	}
	info, token, err := e.svc.Issue(ctx, u.ID, "  CI runner ", 30)
	if err != nil || !tokenPattern.MatchString(token) || info.Name != "CI runner" || info.UserID != u.ID {
		t.Fatalf("issue = %+v, %q, %v", info, token, err)
	}

	// The token works on the MCP endpoint as its user, for its lifetime.
	got, err := e.oauth.Verify(ctx, token, nil)
	if err != nil || got.UserID != u.ID || time.Until(got.Expiration) < 29*day || time.Until(got.Expiration) > 30*day {
		t.Fatalf("verify = %+v, %v", got, err)
	}
	list, _ := e.db.PersonalTokens(ctx, u.ID)
	if len(list) != 1 || list[0].LastUsedAt == nil {
		t.Fatalf("stored = %+v", list)
	}

	if err := e.db.DeletePersonalToken(ctx, u.ID, info.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.oauth.Verify(ctx, token, nil); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("revoked token: %v", err)
	}
}

func TestIssueRejectsInvalidInput(t *testing.T) {
	e := newEnv(t, 90*day)
	u := e.user("carol@example.com")
	for _, c := range []struct {
		name string
		days int
		want error
	}{
		{"", 30, tokens.ErrInvalidName},
		{"  ", 30, tokens.ErrInvalidName},
		{strings.Repeat("x", 101), 30, tokens.ErrInvalidName},
		{"two\nlines", 30, tokens.ErrInvalidName},
		{"rtl‮override", 30, tokens.ErrInvalidName},
		{"ok", 180, tokens.ErrInvalidDays}, // above the maximum
		{"ok", 0, tokens.ErrInvalidDays},
		{"ok", 8, tokens.ErrInvalidDays}, // not offered
	} {
		if _, token, err := e.svc.Issue(ctx, u.ID, c.name, c.days); !errors.Is(err, c.want) || token != "" {
			t.Errorf("%q, %d: %v", c.name, c.days, err)
		}
	}
	if list, _ := e.db.PersonalTokens(ctx, u.ID); len(list) != 0 {
		t.Errorf("invalid input created tokens: %+v", list)
	}
	// Names may hold any printable text, including full-width spaces.
	if _, _, err := e.svc.Issue(ctx, u.ID, "自宅　PC", 90); err != nil {
		t.Errorf("Japanese name: %v", err)
	}
}

func TestIssueRefusesRootAndDisabledUsers(t *testing.T) {
	e := newEnv(t, 90*day)
	setup := secret.NewToken()
	_ = e.db.SetSetupToken(ctx, secret.Hash(setup))
	root, err := e.db.CreateRoot(ctx, secret.Hash(setup), "root@example.com", "x")
	if err != nil {
		t.Fatal(err)
	}
	off := e.user("off@example.com")
	_ = e.db.SetUserDisabled(ctx, off.ID, true)
	for _, id := range []string{root.ID, off.ID} {
		if _, token, err := e.svc.Issue(ctx, id, "x", 7); !errors.Is(err, store.ErrNotFound) || token != "" {
			t.Errorf("issue for %s: %v", id, err)
		}
	}
}

func TestTurnedOff(t *testing.T) {
	e := newEnv(t, 0)
	u := e.user("dana@example.com")
	if e.svc.Enabled() {
		t.Error("enabled with no maximum lifetime")
	}
	if _, _, err := e.svc.Issue(ctx, u.ID, "x", 1); !errors.Is(err, tokens.ErrTurnedOff) {
		t.Errorf("issue while off: %v", err)
	}
	// Tokens issued while the feature was on stop working when it is turned off.
	token := tokens.Prefix + secret.NewToken()
	if _, err := e.db.CreatePersonalToken(ctx, u.ID, "old", secret.Hash(token), day, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := e.oauth.Verify(ctx, token, nil); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("token while off: %v", err)
	}
}

func TestShortMaximumOffersOneLifetime(t *testing.T) {
	e := newEnv(t, 12*time.Hour)
	if got := e.svc.Days(); !slices.Equal(got, []int{1}) {
		t.Errorf("days = %v", got)
	}
}

func TestLoweringTheMaximumShortensTokens(t *testing.T) {
	e := newEnv(t, time.Nanosecond)
	u := e.user("eve@example.com")
	token := tokens.Prefix + secret.NewToken()
	if _, err := e.db.CreatePersonalToken(ctx, u.ID, "long", secret.Hash(token), 90*day, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := e.oauth.Verify(ctx, token, nil); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("token older than the maximum lifetime: %v", err)
	}
}

func TestDisabledUsersTokenStops(t *testing.T) {
	e := newEnv(t, 90*day)
	u := e.user("finn@example.com")
	_, token, err := e.svc.Issue(ctx, u.ID, "x", 7)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.oauth.Verify(ctx, token, nil); err != nil {
		t.Fatal(err)
	}
	_ = e.db.SetUserDisabled(ctx, u.ID, true)
	if _, err := e.oauth.Verify(ctx, token, nil); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("token of a disabled user: %v", err)
	}
}

// TestOAuthTokenWithThePrefix checks that an OAuth access token that happens to start
// with the personal token prefix is still accepted.
func TestOAuthTokenWithThePrefix(t *testing.T) {
	e := newEnv(t, 90*day)
	u := e.user("gen@example.com")
	c := store.OAuthClient{ID: "client-1", Kind: store.ClientDCR, Name: "Test", RedirectURIs: []string{"http://127.0.0.1/cb"}, Metadata: []byte(`{}`)}
	if err := e.db.SaveClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	access := tokens.Prefix + secret.NewToken()[4:]
	g := store.Grant{ID: "00000000-0000-0000-0000-0000000000aa", ClientID: c.ID, UserID: u.ID, Resource: e.oauth.Resource(), Scope: oauthserver.Scope}
	if err := e.db.IssueTokens(ctx, g, secret.Hash(access), secret.Hash("refresh"), time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}
	if info, err := e.oauth.Verify(ctx, access, nil); err != nil || info.UserID != u.ID {
		t.Errorf("verify = %+v, %v", info, err)
	}
	if _, err := e.oauth.Verify(ctx, tokens.Prefix+"unknown", nil); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("unknown token: %v", err)
	}
}
