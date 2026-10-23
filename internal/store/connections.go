package store

import (
	"context"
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
	ExpiresAt *time.Time `db:"expires_at"`
	UpdatedAt time.Time  `db:"updated_at"`
}

const connectionColumns = `user_id, server, kind, secret, expires_at, updated_at`

// SaveConnection stores or replaces a user's credential for a server.
func (s *Store) SaveConnection(ctx context.Context, c Connection) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO upstream_connections (user_id, server, kind, secret, expires_at) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (user_id, server) DO UPDATE SET kind = EXCLUDED.kind, secret = EXCLUDED.secret,
			expires_at = EXCLUDED.expires_at, updated_at = now()`,
		c.UserID, c.Server, c.Kind, c.Secret, c.ExpiresAt)
	return err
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

// RecentConnectionUsers returns active users with a credential for server, most
// recently updated first; the gateway lists the server's tools on their behalf.
func (s *Store) RecentConnectionUsers(ctx context.Context, server string, limit int) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT c.user_id FROM upstream_connections c JOIN users u ON u.id = c.user_id
		WHERE c.server = $1 AND u.disabled_at IS NULL ORDER BY c.updated_at DESC LIMIT $2`, server, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// DeleteConnection forgets a user's credential for a server.
func (s *Store) DeleteConnection(ctx context.Context, userID, server string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM upstream_connections WHERE user_id = $1 AND server = $2`, userID, server)
	return err
}

// UpdateConnection replaces a credential under a row lock: update receives the current
// value and returns the new one, or nil to keep it. It lets one replica refresh a token
// while concurrent callers wait and then use the refreshed token.
func (s *Store) UpdateConnection(ctx context.Context, userID, server string, update func(Connection) (*Connection, error)) (Connection, error) {
	var out Connection
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+connectionColumns+` FROM upstream_connections WHERE user_id = $1 AND server = $2 FOR UPDATE`, userID, server)
		cur, err := one[Connection](rows, err)
		if err != nil {
			return err
		}
		next, err := update(cur)
		if err != nil {
			return err
		}
		if next == nil {
			out = cur
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE upstream_connections SET secret = $3, expires_at = $4, updated_at = now() WHERE user_id = $1 AND server = $2`,
			userID, server, next.Secret, next.ExpiresAt)
		out = *next
		return err
	})
	return out, err
}

// UpstreamClient is the gateway's registration at an upstream authorization server.
type UpstreamClient struct {
	Server       string `db:"server"`
	Issuer       string `db:"issuer"`
	ClientID     string `db:"client_id"`
	ClientSecret []byte `db:"client_secret"`
}

// UpstreamClient returns the stored registration for a server.
func (s *Store) UpstreamClient(ctx context.Context, server string) (UpstreamClient, error) {
	rows, err := s.pool.Query(ctx, `SELECT server, issuer, client_id, client_secret FROM upstream_oauth_clients WHERE server = $1`, server)
	return one[UpstreamClient](rows, err)
}

// SaveUpstreamClient stores a registration, keeping an existing one if two replicas
// register at the same time. It returns the registration in effect.
func (s *Store) SaveUpstreamClient(ctx context.Context, c UpstreamClient) (UpstreamClient, error) {
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO upstream_oauth_clients (server, issuer, client_id, client_secret) VALUES ($1, $2, $3, $4)
		ON CONFLICT (server) DO NOTHING`, c.Server, c.Issuer, c.ClientID, c.ClientSecret); err != nil {
		return UpstreamClient{}, err
	}
	return s.UpstreamClient(ctx, c.Server)
}

// DeleteUpstreamClient forgets a registration, e.g. when the upstream no longer knows it.
func (s *Store) DeleteUpstreamClient(ctx context.Context, server string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM upstream_oauth_clients WHERE server = $1`, server)
	return err
}
