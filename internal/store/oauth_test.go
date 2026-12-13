package store_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/testutil/testdb"
)

func oauthFixture(t *testing.T) (*store.Store, store.User, store.OAuthClient) {
	t.Helper()
	s := testdb.New(t)
	u, err := s.CreateUser(ctx, "carol@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	c := store.OAuthClient{ID: "client-1", Kind: store.ClientDCR, Name: "Test client", RedirectURIs: []string{"http://127.0.0.1/cb"}, Metadata: []byte(`{}`)}
	if err := s.SaveClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	return s, u, c
}

func TestCodeIsSingleUse(t *testing.T) {
	s, u, c := oauthFixture(t)
	code := secret.Hash("code")
	in := store.AuthCode{ClientID: c.ID, UserID: u.ID, RedirectURI: "http://127.0.0.1/cb", CodeChallenge: "x", Resource: "http://gw.test/mcp"}
	if err := s.SaveCode(ctx, code, in, time.Minute); err != nil {
		t.Fatal(err)
	}
	got, err := s.ConsumeCode(ctx, code)
	if err != nil || got != in {
		t.Fatalf("ConsumeCode = %+v, %v", got, err)
	}
	if _, err := s.ConsumeCode(ctx, code); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("code reused: %v", err)
	}
}

func TestExpiredCodeIsRejected(t *testing.T) {
	s, u, c := oauthFixture(t)
	code := secret.Hash("code")
	_ = s.SaveCode(ctx, code, store.AuthCode{ClientID: c.ID, UserID: u.ID, RedirectURI: "x", CodeChallenge: "x", Resource: "x"}, -time.Second)
	if _, err := s.ConsumeCode(ctx, code); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expired code: %v", err)
	}
}

func TestRefreshRotationAndReuseDetection(t *testing.T) {
	s, u, c := oauthFixture(t)
	g := store.Grant{ID: "00000000-0000-0000-0000-000000000002", ClientID: c.ID, UserID: u.ID, Resource: "http://gw.test/mcp", Scope: "mcp"}
	a1, r1 := secret.Hash("a1"), secret.Hash("r1")
	if err := s.IssueTokens(ctx, g, a1, r1, time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}
	tok, err := s.LookupAccessToken(ctx, a1)
	if err != nil || tok.UserID != u.ID || tok.Resource != g.Resource {
		t.Fatalf("lookup = %+v, %v", tok, err)
	}

	if _, err := s.RotateRefresh(ctx, r1, secret.Hash("a2"), secret.Hash("r2"), "other-client", time.Hour, time.Hour); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("refresh by another client: %v", err)
	}
	got, err := s.RotateRefresh(ctx, r1, secret.Hash("a2"), secret.Hash("r2"), c.ID, time.Hour, time.Hour)
	if err != nil || got.UserID != u.ID || got.Scope != "mcp" {
		t.Fatalf("rotate = %+v, %v", got, err)
	}
	if _, err := s.LookupAccessToken(ctx, secret.Hash("a2")); err != nil {
		t.Errorf("new access token: %v", err)
	}

	// Replaying r1 signals theft: the whole grant is revoked.
	if _, err := s.RotateRefresh(ctx, r1, secret.Hash("a3"), secret.Hash("r3"), c.ID, time.Hour, time.Hour); !errors.Is(err, store.ErrTokenReused) {
		t.Errorf("replay: %v", err)
	}
	for _, h := range [][]byte{a1, secret.Hash("a2")} {
		if _, err := s.LookupAccessToken(ctx, h); !errors.Is(err, store.ErrNotFound) {
			t.Error("family token survived reuse detection")
		}
	}
	if _, err := s.RotateRefresh(ctx, secret.Hash("r2"), secret.Hash("a4"), secret.Hash("r4"), c.ID, time.Hour, time.Hour); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("revoked refresh token still works: %v", err)
	}
}

func TestRevokeToken(t *testing.T) {
	s, u, c := oauthFixture(t)
	g := store.Grant{ID: "00000000-0000-0000-0000-000000000003", ClientID: c.ID, UserID: u.ID, Resource: "x"}
	a, r := secret.Hash("a"), secret.Hash("r")
	_ = s.IssueTokens(ctx, g, a, r, time.Hour, time.Hour)
	if err := s.RevokeToken(ctx, r, "someone-else"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupAccessToken(ctx, a); err != nil {
		t.Error("another client revoked our token")
	}
	if err := s.RevokeToken(ctx, r, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupAccessToken(ctx, a); !errors.Is(err, store.ErrNotFound) {
		t.Error("access token survived revoking its refresh token")
	}
}

func TestConsent(t *testing.T) {
	s, u, c := oauthFixture(t)
	if ok, _ := s.HasConsent(ctx, u.ID, c.ID); ok {
		t.Error("consent before approval")
	}
	if err := s.SaveConsent(ctx, u.ID, c.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveConsent(ctx, u.ID, c.ID); err != nil {
		t.Errorf("saving twice: %v", err)
	}
	if ok, _ := s.HasConsent(ctx, u.ID, c.ID); !ok {
		t.Error("consent not recorded")
	}
}

func TestProviders(t *testing.T) {
	s := testdb.New(t)
	p, err := s.CreateProvider(ctx, store.ProviderInput{
		Kind: store.ProviderGoogle, Name: "Google", Issuer: "https://accounts.google.test", ClientID: "cid", Enabled: true,
		SealSecret: func(id string) []byte { return []byte("sealed:" + id) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(p.ClientSecret) != "sealed:"+p.ID {
		t.Errorf("secret %q", p.ClientSecret)
	}
	// Updating without a new secret keeps the old one.
	if err := s.UpdateProvider(ctx, p.ID, store.ProviderInput{Kind: store.ProviderGoogle, Name: "Google", Issuer: p.Issuer, ClientID: "cid2"}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Provider(ctx, p.ID)
	if got.ClientID != "cid2" || string(got.ClientSecret) != "sealed:"+p.ID || got.Enabled {
		t.Errorf("after update %+v", got)
	}
	if list, _ := s.Providers(ctx, true); len(list) != 0 {
		t.Errorf("disabled provider listed: %v", list)
	}
	if err := s.DeleteProvider(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
}

// TestReuseAndRotationRace replays a used refresh token while the current one rotates.
// Whatever the interleaving, no token of the grant may survive the reuse detection.
func TestReuseAndRotationRace(t *testing.T) {
	for i := range 20 {
		s, u, c := oauthFixture(t)
		g := store.Grant{ID: newGrantID(i), ClientID: c.ID, UserID: u.ID, Resource: "x"}
		r1, r2 := secret.Hash("r1"), secret.Hash("r2")
		_ = s.IssueTokens(ctx, g, secret.Hash("a1"), r1, time.Hour, time.Hour)
		if _, err := s.RotateRefresh(ctx, r1, secret.Hash("a2"), r2, c.ID, time.Hour, time.Hour); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = s.RotateRefresh(ctx, r2, secret.Hash("a3"), secret.Hash("r3"), c.ID, time.Hour, time.Hour)
		}()
		_, _ = s.RotateRefresh(ctx, r1, secret.Hash("x"), secret.Hash("y"), c.ID, time.Hour, time.Hour)
		<-done
		for _, h := range [][]byte{secret.Hash("a2"), secret.Hash("a3")} {
			if _, err := s.LookupAccessToken(ctx, h); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("round %d: a token survived reuse detection", i)
			}
		}
	}
}

func newGrantID(i int) string {
	return fmt.Sprintf("00000000-0000-0000-0000-%012d", i+100)
}
