package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ErrIdentityMismatch means the user is already linked to a different account at the
// same identity provider.
var ErrIdentityMismatch = errors.New("user is linked to a different account at this identity provider")

// UserByIdentity finds the user linked to an identity-provider account.
func (s *Store) UserByIdentity(ctx context.Context, issuer, subject string) (User, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT u.id, u.email, u.display_name, u.is_root, u.disabled_at, u.created_at
		FROM user_identities i JOIN users u ON u.id = i.user_id
		WHERE i.issuer = $1 AND i.subject = $2`, issuer, subject)
	return one[User](rows, err)
}

// LinkIdentity binds an identity-provider account to a user on first sign-in. It fails
// with ErrIdentityMismatch if the user is already bound to another account at that
// provider, and ErrConflict if the account is bound to another user.
func (s *Store) LinkIdentity(ctx context.Context, userID, issuer, subject string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var existing string
		err := tx.QueryRow(ctx, `SELECT subject FROM user_identities WHERE user_id = $1 AND issuer = $2 FOR UPDATE`,
			userID, issuer).Scan(&existing)
		switch {
		case err == nil:
			if existing != subject {
				return ErrIdentityMismatch
			}
			return nil
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO user_identities (user_id, issuer, subject) VALUES ($1, $2, $3)`, userID, issuer, subject)
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return err
	})
}

// UnlinkIdentities forgets every identity-provider account of a user, e.g. after the
// person's account was recreated at the provider.
func (s *Store) UnlinkIdentities(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM user_identities WHERE user_id = $1`, userID)
	return err
}
