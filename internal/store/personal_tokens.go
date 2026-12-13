package store

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

// PersonalToken is a bearer token an administrator issued for a user's MCP client,
// possibly their own. The token itself is never stored, only its hash.
type PersonalToken struct {
	ID         string     `db:"id"`
	UserID     string     `db:"user_id"`
	Name       string     `db:"name"`
	CreatedAt  time.Time  `db:"created_at"`
	ExpiresAt  time.Time  `db:"expires_at"`
	LastUsedAt *time.Time `db:"last_used_at"`
}

const personalTokenColumns = `t.id, t.user_id, t.name, t.created_at, t.expires_at, t.last_used_at`

// ErrTokenLimit means the user already has as many personal tokens as allowed.
var ErrTokenLimit = errors.New("too many personal tokens")

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// CreatePersonalToken stores a new token for an active, non-root user. The user's row is
// locked while counting, so concurrent requests cannot exceed limit.
func (s *Store) CreatePersonalToken(ctx context.Context, userID, name string, hash []byte, ttl time.Duration, limit int) (PersonalToken, error) {
	var t PersonalToken
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var eligible bool
		err := tx.QueryRow(ctx, `SELECT disabled_at IS NULL AND NOT is_root FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&eligible)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !eligible) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM personal_tokens WHERE user_id = $1`, userID).Scan(&n); err != nil {
			return err
		}
		if n >= limit {
			return ErrTokenLimit
		}
		rows, err := tx.Query(ctx, `
			INSERT INTO personal_tokens AS t (user_id, name, token_hash, expires_at)
			VALUES ($1, $2, $3, now() + $4 * interval '1 second')
			RETURNING `+personalTokenColumns, userID, name, hash, seconds(ttl))
		t, err = one[PersonalToken](rows, err)
		return err
	})
	return t, err
}

// PersonalTokens lists a user's tokens, newest first, including expired ones that have
// not been cleaned up yet.
func (s *Store) PersonalTokens(ctx context.Context, userID string) ([]PersonalToken, error) {
	if !uuidPattern.MatchString(userID) {
		return nil, ErrNotFound
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+personalTokenColumns+` FROM personal_tokens t
		WHERE t.user_id = $1 ORDER BY t.created_at DESC, t.id`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[PersonalToken])
}

// DeletePersonalToken revokes one of a user's tokens.
func (s *Store) DeletePersonalToken(ctx context.Context, userID, id string) error {
	if !uuidPattern.MatchString(userID) || !uuidPattern.MatchString(id) {
		return ErrNotFound
	}
	t, err := s.pool.Exec(ctx, `DELETE FROM personal_tokens WHERE user_id = $1 AND id = $2`, userID, id)
	return notFoundIfNone(t.RowsAffected(), err)
}

// LookupPersonalToken returns an unexpired token of an active user.
func (s *Store) LookupPersonalToken(ctx context.Context, hash []byte) (PersonalToken, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+personalTokenColumns+`
		FROM personal_tokens t JOIN users u ON u.id = t.user_id
		WHERE t.token_hash = $1 AND t.expires_at > now() AND u.disabled_at IS NULL AND NOT u.is_root`, hash)
	return one[PersonalToken](rows, err)
}

// TouchPersonalToken records that a token was just used.
func (s *Store) TouchPersonalToken(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `UPDATE personal_tokens SET last_used_at = now() WHERE id = $1`, id)
	return err
}
