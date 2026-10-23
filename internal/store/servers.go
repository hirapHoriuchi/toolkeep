package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// ServerRecord is an upstream server registered in the admin UI.
type ServerRecord struct {
	Name       string          `db:"name"`
	Definition json.RawMessage `db:"definition"`
	Secrets    []byte          `db:"secrets"`
	Enabled    bool            `db:"enabled"`
	UpdatedAt  time.Time       `db:"updated_at"`
}

const serverColumns = `name, definition, secrets, enabled, updated_at`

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

// SaveServer creates or replaces a registered server. keepSecrets leaves the stored
// secrets untouched, for edits that do not change them.
func (s *Store) SaveServer(ctx context.Context, r ServerRecord, keepSecrets bool) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO upstream_servers (name, definition, secrets, enabled) VALUES ($1, $2, $3, $4)
			ON CONFLICT (name) DO UPDATE SET definition = EXCLUDED.definition, enabled = EXCLUDED.enabled,
				secrets = CASE WHEN $5 THEN upstream_servers.secrets ELSE EXCLUDED.secrets END, updated_at = now()`,
			r.Name, r.Definition, r.Secrets, r.Enabled, keepSecrets); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE instance SET servers_version = servers_version + 1`)
		return err
	})
}

// DeleteServer removes a registered server, its users' credentials and its client registration.
func (s *Store) DeleteServer(ctx context.Context, name string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		t, err := tx.Exec(ctx, `DELETE FROM upstream_servers WHERE name = $1`, name)
		if err = notFoundIfNone(t.RowsAffected(), err); err != nil {
			return err
		}
		for _, q := range []string{
			`DELETE FROM upstream_connections WHERE server = $1`,
			`DELETE FROM upstream_oauth_clients WHERE server = $1`,
		} {
			if _, err := tx.Exec(ctx, q, name); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE instance SET servers_version = servers_version + 1`)
		return err
	})
}
