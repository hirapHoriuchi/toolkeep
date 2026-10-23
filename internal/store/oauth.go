package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// OAuth client kinds.
const (
	ClientDCR  = "dcr"
	ClientCIMD = "cimd"
)

// OAuthClient is a registered MCP client.
type OAuthClient struct {
	ID           string          `db:"id"`
	Kind         string          `db:"kind"`
	Name         string          `db:"name"`
	RedirectURIs []string        `db:"redirect_uris"`
	Metadata     json.RawMessage `db:"metadata"`
	FetchedAt    time.Time       `db:"fetched_at"`
}

const clientColumns = `id, kind, name, redirect_uris, metadata, fetched_at`

// SaveClient inserts a client or, for CIMD clients, refreshes its fetched metadata.
func (s *Store) SaveClient(ctx context.Context, c OAuthClient) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO oauth_clients (id, kind, name, redirect_uris, metadata) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, redirect_uris = EXCLUDED.redirect_uris,
			metadata = EXCLUDED.metadata, fetched_at = now()`,
		c.ID, c.Kind, c.Name, c.RedirectURIs, c.Metadata)
	return err
}

// Client returns a registered client.
func (s *Store) Client(ctx context.Context, id string) (OAuthClient, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+clientColumns+` FROM oauth_clients WHERE id = $1`, id)
	return one[OAuthClient](rows, err)
}

// HasConsent reports whether the user approved the client before.
func (s *Store) HasConsent(ctx context.Context, userID, clientID string) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM oauth_consents WHERE user_id = $1 AND client_id = $2)`, userID, clientID).Scan(&ok)
	return ok, err
}

// SaveConsent records that the user approved the client.
func (s *Store) SaveConsent(ctx context.Context, userID, clientID string) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO oauth_consents (user_id, client_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, userID, clientID)
	return err
}

// AuthCode is an issued authorization code.
type AuthCode struct {
	ClientID      string `db:"client_id"`
	UserID        string `db:"user_id"`
	RedirectURI   string `db:"redirect_uri"`
	CodeChallenge string `db:"code_challenge"`
	Resource      string `db:"resource"`
	Scope         string `db:"scope"`
}

// SaveCode stores an authorization code hash.
func (s *Store) SaveCode(ctx context.Context, codeHash []byte, c AuthCode, ttl time.Duration) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, resource, scope, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, now() + $8 * interval '1 second')`,
		codeHash, c.ClientID, c.UserID, c.RedirectURI, c.CodeChallenge, c.Resource, c.Scope, seconds(ttl))
	return err
}

// ConsumeCode deletes and returns an unexpired code, so each code works only once.
func (s *Store) ConsumeCode(ctx context.Context, codeHash []byte) (AuthCode, error) {
	rows, err := s.pool.Query(ctx, `
		DELETE FROM oauth_codes WHERE code_hash = $1 AND expires_at > now()
		RETURNING client_id, user_id, redirect_uri, code_challenge, resource, scope`, codeHash)
	return one[AuthCode](rows, err)
}

// Grant is one authorization of a client by a user.
type Grant struct {
	ID       string `db:"id"`
	ClientID string `db:"client_id"`
	UserID   string `db:"user_id"`
	Resource string `db:"resource"`
	Scope    string `db:"scope"`
}

// IssueTokens creates a grant with its first access and refresh token.
func (s *Store) IssueTokens(ctx context.Context, g Grant, accessHash, refreshHash []byte, accessTTL, refreshTTL time.Duration) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO oauth_grants (id, client_id, user_id, resource, scope) VALUES ($1, $2, $3, $4, $5)`,
			g.ID, g.ClientID, g.UserID, g.Resource, g.Scope); err != nil {
			return err
		}
		return insertTokens(ctx, tx, g.ID, accessHash, refreshHash, accessTTL, refreshTTL)
	})
}

func insertTokens(ctx context.Context, tx pgx.Tx, grantID string, accessHash, refreshHash []byte, accessTTL, refreshTTL time.Duration) error {
	const q = `
		INSERT INTO oauth_tokens (token_hash, kind, grant_id, expires_at)
		VALUES ($1, $2, $3, now() + $4 * interval '1 second')`
	if _, err := tx.Exec(ctx, q, accessHash, "access", grantID, seconds(accessTTL)); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, q, refreshHash, "refresh", grantID, seconds(refreshTTL))
	return err
}

// ErrTokenReused means a refresh token was presented twice; its grant has been revoked.
var ErrTokenReused = errors.New("refresh token reused")

// RotateRefresh exchanges a refresh token for a new pair. The grant row is locked first,
// so rotation, reuse detection and revocation of one grant are strictly ordered.
// Presenting an already used refresh token revokes the grant, as it suggests theft.
func (s *Store) RotateRefresh(ctx context.Context, refreshHash, newAccess, newRefresh []byte, clientID string, accessTTL, refreshTTL time.Duration) (Grant, error) {
	var g Grant
	reused := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var grantID string
		err := tx.QueryRow(ctx, `SELECT grant_id FROM oauth_tokens WHERE token_hash = $1 AND kind = 'refresh'`, refreshHash).Scan(&grantID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var revoked, disabled bool
		err = tx.QueryRow(ctx, `
			SELECT g.id, g.client_id, g.user_id, g.resource, g.scope, g.revoked_at IS NOT NULL, u.disabled_at IS NOT NULL
			FROM oauth_grants g JOIN users u ON u.id = g.user_id
			WHERE g.id = $1 FOR UPDATE OF g`, grantID).
			Scan(&g.ID, &g.ClientID, &g.UserID, &g.Resource, &g.Scope, &revoked, &disabled)
		if err != nil {
			return err
		}
		if revoked || disabled || g.ClientID != clientID {
			return ErrNotFound
		}
		var usedAt *time.Time
		var expired bool
		if err := tx.QueryRow(ctx, `SELECT used_at, expires_at <= now() FROM oauth_tokens WHERE token_hash = $1`, refreshHash).
			Scan(&usedAt, &expired); err != nil {
			return err
		}
		if usedAt != nil {
			reused = true
			_, err := tx.Exec(ctx, `UPDATE oauth_grants SET revoked_at = now() WHERE id = $1`, g.ID)
			return err // commit the revocation
		}
		if expired {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, `UPDATE oauth_tokens SET used_at = now() WHERE token_hash = $1`, refreshHash); err != nil {
			return err
		}
		return insertTokens(ctx, tx, g.ID, newAccess, newRefresh, accessTTL, refreshTTL)
	})
	if err != nil {
		return Grant{}, err
	}
	if reused {
		return Grant{}, ErrTokenReused
	}
	return g, nil
}

// AccessToken is a valid access token and its owner.
type AccessToken struct {
	UserID    string    `db:"user_id"`
	ClientID  string    `db:"client_id"`
	Resource  string    `db:"resource"`
	Scope     string    `db:"scope"`
	ExpiresAt time.Time `db:"expires_at"`
}

// LookupAccessToken returns an unexpired access token of an unrevoked grant of an active user.
func (s *Store) LookupAccessToken(ctx context.Context, hash []byte) (AccessToken, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT g.user_id, g.client_id, g.resource, g.scope, t.expires_at
		FROM oauth_tokens t
		JOIN oauth_grants g ON g.id = t.grant_id
		JOIN users u ON u.id = g.user_id
		WHERE t.token_hash = $1 AND t.kind = 'access' AND t.expires_at > now()
		  AND g.revoked_at IS NULL AND u.disabled_at IS NULL`, hash)
	return one[AccessToken](rows, err)
}

// RevokeToken revokes the grant of the given access or refresh token (RFC 7009), if it
// belongs to clientID.
func (s *Store) RevokeToken(ctx context.Context, hash []byte, clientID string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE oauth_grants SET revoked_at = now()
		WHERE revoked_at IS NULL AND client_id = $2
		  AND id = (SELECT grant_id FROM oauth_tokens WHERE token_hash = $1)`, hash, clientID)
	return err
}
