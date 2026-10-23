package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Connection kinds.
const (
	ConnectionOAuth   = "oauth"
	ConnectionHeaders = "headers"
)

// Connection is a user's sealed credential for one upstream server.
type Connection struct {
	UserID    string     `db:"user_id"`
	Server    string     `db:"server"`
	Kind      string     `db:"kind"`
	Secret    []byte     `db:"secret"`
	Revision  int64      `db:"revision"`
	ExpiresAt *time.Time `db:"expires_at"`
	UpdatedAt time.Time  `db:"updated_at"`
}

const connectionColumns = `user_id, server, kind, secret, revision, expires_at, updated_at`

// SaveConnection stores or replaces a user's credential for a server. generation is the
// server's generation the credential was obtained under; ErrStaleServer means the
// server's settings changed meanwhile.
func (s *Store) SaveConnection(ctx context.Context, c Connection, generation int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := checkGeneration(ctx, tx, c.Server, generation); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO upstream_connections (user_id, server, kind, secret, expires_at) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (user_id, server) DO UPDATE SET kind = EXCLUDED.kind, secret = EXCLUDED.secret,
				expires_at = EXCLUDED.expires_at, revision = upstream_connections.revision + 1, updated_at = now()`,
			c.UserID, c.Server, c.Kind, c.Secret, c.ExpiresAt)
		return err
	})
}

// Connection returns a user's credential for a server.
func (s *Store) Connection(ctx context.Context, userID, server string) (Connection, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+connectionColumns+` FROM upstream_connections WHERE user_id = $1 AND server = $2`, userID, server)
	return one[Connection](rows, err)
}

// Connections lists a user's credentials.
func (s *Store) Connections(ctx context.Context, userID string) ([]Connection, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+connectionColumns+` FROM upstream_connections WHERE user_id = $1 ORDER BY server`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Connection])
}

// DeleteConnection forgets a user's credential for a server.
func (s *Store) DeleteConnection(ctx context.Context, userID, server string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM upstream_connections WHERE user_id = $1 AND server = $2`, userID, server)
	return err
}

// DeleteConnectionRevision forgets a credential only if it is still at revision, so a
// late failure of an old credential cannot remove one saved since.
func (s *Store) DeleteConnectionRevision(ctx context.Context, userID, server string, revision int64) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM upstream_connections WHERE user_id = $1 AND server = $2 AND revision = $3`, userID, server, revision)
	return err
}

// ErrDeleteConnection, returned by an UpdateConnection callback, removes the credential
// inside the same locked transaction.
var ErrDeleteConnection = errors.New("delete the connection")

// UpdateConnection replaces a credential under a row lock: update receives the current
// value and returns the new one, nil to keep it, or ErrDeleteConnection to remove it. It
// lets one replica refresh a token while concurrent callers wait and then reuse it.
func (s *Store) UpdateConnection(ctx context.Context, userID, server string, update func(Connection) (*Connection, error)) (Connection, error) {
	var out Connection
	deleted := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+connectionColumns+` FROM upstream_connections WHERE user_id = $1 AND server = $2 FOR UPDATE`, userID, server)
		cur, err := one[Connection](rows, err)
		if err != nil {
			return err
		}
		next, err := update(cur)
		if errors.Is(err, ErrDeleteConnection) {
			deleted = true
			_, err = tx.Exec(ctx, `DELETE FROM upstream_connections WHERE user_id = $1 AND server = $2`, userID, server)
			return err
		}
		if err != nil {
			return err
		}
		if next == nil {
			out = cur
			return nil
		}
		return tx.QueryRow(ctx, `
			UPDATE upstream_connections SET secret = $3, expires_at = $4, revision = revision + 1, updated_at = now()
			WHERE user_id = $1 AND server = $2 RETURNING `+connectionColumns, userID, server, next.Secret, next.ExpiresAt).
			Scan(&out.UserID, &out.Server, &out.Kind, &out.Secret, &out.Revision, &out.ExpiresAt, &out.UpdatedAt)
	})
	if err == nil && deleted {
		return Connection{}, ErrNotFound
	}
	return out, err
}

// UpstreamClient is the gateway's registration at an upstream authorization server.
type UpstreamClient struct {
	Server       string `db:"server"`
	Issuer       string `db:"issuer"`
	ClientID     string `db:"client_id"`
	ClientSecret []byte `db:"client_secret"`
}

// UpstreamClient returns the registration for a server at an issuer.
func (s *Store) UpstreamClient(ctx context.Context, server, issuer string) (UpstreamClient, error) {
	rows, err := s.pool.Query(ctx, `SELECT server, issuer, client_id, client_secret FROM upstream_oauth_clients WHERE server = $1 AND issuer = $2`, server, issuer)
	return one[UpstreamClient](rows, err)
}

// SaveUpstreamClient stores a registration made under the server's generation,
// keeping an existing one if two replicas registered at the same time. It returns the
// registration in effect.
func (s *Store) SaveUpstreamClient(ctx context.Context, c UpstreamClient, generation int64) (UpstreamClient, error) {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := checkGeneration(ctx, tx, c.Server, generation); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO upstream_oauth_clients (server, issuer, client_id, client_secret) VALUES ($1, $2, $3, $4)
			ON CONFLICT (server, issuer) DO NOTHING`, c.Server, c.Issuer, c.ClientID, c.ClientSecret)
		return err
	})
	if err != nil {
		return UpstreamClient{}, err
	}
	return s.UpstreamClient(ctx, c.Server, c.Issuer)
}
