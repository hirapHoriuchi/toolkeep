package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/testutil/testdb"
)

// A credential obtained before a server moved cannot be saved afterwards, and the
// move removes the credentials saved before it.
func TestServerGenerationGuardsCredentials(t *testing.T) {
	s := testdb.New(t)
	ctx := context.Background()
	u, _ := s.CreateUser(ctx, "gen@example.com", "")
	save := func(purge bool) {
		t.Helper()
		err := s.SaveServer(ctx, "wiki", func(*store.ServerRecord) (store.ServerRecord, bool, error) {
			return store.ServerRecord{Definition: json.RawMessage(`{}`), Enabled: true}, purge, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	save(false)
	rec, _ := s.Server(ctx, "wiki")
	conn := store.Connection{UserID: u.ID, Server: "wiki", Kind: store.ConnectionHeaders, Secret: []byte("x")}
	if err := s.SaveConnection(ctx, conn, rec.Generation); err != nil {
		t.Fatal(err)
	}
	save(true)
	if _, err := s.Connection(ctx, u.ID, "wiki"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("credential survived the move: %v", err)
	}
	if err := s.SaveConnection(ctx, conn, rec.Generation); !errors.Is(err, store.ErrStaleServer) {
		t.Errorf("stale credential saved: %v", err)
	}
	if _, err := s.SaveUpstreamClient(ctx, store.UpstreamClient{Server: "wiki", Issuer: "https://as.test", ClientID: "c"}, rec.Generation); !errors.Is(err, store.ErrStaleServer) {
		t.Errorf("stale registration saved: %v", err)
	}
	// Servers from the configuration file are at generation 0.
	if err := s.SaveConnection(ctx, store.Connection{UserID: u.ID, Server: "fromfile", Kind: store.ConnectionHeaders, Secret: []byte("x")}, 0); err != nil {
		t.Errorf("file server: %v", err)
	}
}
