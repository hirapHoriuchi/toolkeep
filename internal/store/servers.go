package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ServerRecord is an upstream server registered in the admin UI.
type ServerRecord struct {
	Name       string          `db:"name"`
	Definition json.RawMessage `db:"definition"`
	Secrets    []byte          `db:"secrets"`
	Enabled    bool            `db:"enabled"`
	Generation int64           `db:"generation"`
	UpdatedAt  time.Time       `db:"updated_at"`
}

const serverColumns = `name, definition, secrets, enabled, generation, updated_at`

// ErrStaleServer refuses saving a credential obtained under settings that have since
// changed.
var ErrStaleServer = errors.New("the server's settings changed; connect again")

// ServersVersion returns the counter that changes whenever registered servers change.
func (s *Store) ServersVersion(ctx context.Context) (int64, error) {
	var v int64
	err := s.pool.QueryRow(ctx, `SELECT servers_version FROM instance`).Scan(&v)
	return v, err
}

// Servers lists registered servers by name, with the version they were read at.
func (s *Store) Servers(ctx context.Context) ([]ServerRecord, int64, error) {
	var out []ServerRecord
	var version int64
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT servers_version FROM instance`).Scan(&version); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+serverColumns+` FROM upstream_servers ORDER BY name`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByName[ServerRecord])
		return err
	})
	return out, version, err
}

// Server returns one registered server.
func (s *Store) Server(ctx context.Context, name string) (ServerRecord, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+serverColumns+` FROM upstream_servers WHERE name = $1`, name)
	return one[ServerRecord](rows, err)
}

// SaveServer creates or replaces a registered server. build receives the stored record
// (nil for a new server), read under a row lock, and returns the record to save and
// whether the change moves credentials elsewhere. If so, the server's users' credentials
// and client registrations are removed in the same transaction and its generation
// advances, so credentials obtained under the old settings can no longer be saved.
func (s *Store) SaveServer(ctx context.Context, name string, build func(old *ServerRecord) (ServerRecord, bool, error)) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+serverColumns+` FROM upstream_servers WHERE name = $1 FOR UPDATE`, name)
		var old *ServerRecord
		switch rec, err := one[ServerRecord](rows, err); {
		case err == nil:
			old = &rec
		case !errors.Is(err, ErrNotFound):
			return err
		}
		r, purge, err := build(old)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO upstream_servers (name, definition, secrets, enabled) VALUES ($1, $2, $3, $4)
			ON CONFLICT (name) DO UPDATE SET definition = EXCLUDED.definition, enabled = EXCLUDED.enabled,
				secrets = EXCLUDED.secrets, updated_at = now(),
				generation = upstream_servers.generation + CASE WHEN $5 THEN 1 ELSE 0 END`,
			name, r.Definition, r.Secrets, r.Enabled, purge); err != nil {
			return err
		}
		if purge {
			if err := purgeServerCredentials(ctx, tx, name); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE instance SET servers_version = servers_version + 1`)
		return err
	})
}

// checkGeneration fails unless server is at generation, locking its row against
// changes until the transaction ends. Servers from the configuration file are not
// stored and have generation 0.
func checkGeneration(ctx context.Context, tx pgx.Tx, server string, generation int64) error {
	var current int64
	err := tx.QueryRow(ctx, `SELECT generation FROM upstream_servers WHERE name = $1 FOR SHARE`, server).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		current = 0
	} else if err != nil {
		return err
	}
	if current != generation {
		return ErrStaleServer
	}
	return nil
}

func purgeServerCredentials(ctx context.Context, tx pgx.Tx, name string) error {
	for _, q := range []string{
		`DELETE FROM upstream_connections WHERE server = $1`,
		`DELETE FROM upstream_oauth_clients WHERE server = $1`,
	} {
		if _, err := tx.Exec(ctx, q, name); err != nil {
			return err
		}
	}
	return nil
}

// DeleteServer removes a registered server, its users' credentials and its client registration.
func (s *Store) DeleteServer(ctx context.Context, name string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		t, err := tx.Exec(ctx, `DELETE FROM upstream_servers WHERE name = $1`, name)
		if err = notFoundIfNone(t.RowsAffected(), err); err != nil {
			return err
		}
		if err := purgeServerCredentials(ctx, tx, name); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE instance SET servers_version = servers_version + 1`)
		return err
	})
}
