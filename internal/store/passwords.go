package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Purposes of a password link.
const (
	// PasswordInvite lets an invited user choose a first password.
	PasswordInvite = "invite"
	// PasswordReset lets a user with a password choose a new one.
	PasswordReset = "reset"
)

// ErrTooSoon refuses a new password link while the previous one is still fresh.
var ErrTooSoon = errors.New("a password link was sent moments ago")

// PasswordLink is a pending one-time password link.
type PasswordLink struct {
	User    User
	Purpose string
}

// IssuePasswordToken stores a new one-time link for a user, replacing any earlier one.
// When the earlier link was issued less than minInterval ago it is kept and ErrTooSoon
// is returned, so the link cannot be used to flood a mailbox.
func (s *Store) IssuePasswordToken(ctx context.Context, userID, purpose string, tokenHash []byte, ttl, minInterval time.Duration) error {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO password_tokens (user_id, token_hash, purpose, expires_at)
		VALUES ($1, $2, $3, now() + $4 * interval '1 second')
		ON CONFLICT (user_id) DO UPDATE SET
			token_hash = EXCLUDED.token_hash, purpose = EXCLUDED.purpose,
			created_at = now(), expires_at = EXCLUDED.expires_at
		WHERE password_tokens.created_at <= now() - $5 * interval '1 second'`,
		userID, tokenHash, purpose, seconds(ttl), seconds(minInterval))
	if err == nil && tag.RowsAffected() == 0 {
		return ErrTooSoon
	}
	return err
}

// DiscardPasswordToken deletes a user's link, if it is still the one with tokenHash.
func (s *Store) DiscardPasswordToken(ctx context.Context, userID string, tokenHash []byte) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM password_tokens WHERE user_id = $1 AND token_hash = $2`, userID, tokenHash)
	return err
}

// PasswordLinkFor returns the unexpired link with the given token hash, for an active
// user other than root.
func (s *Store) PasswordLinkFor(ctx context.Context, tokenHash []byte) (PasswordLink, error) {
	var l PasswordLink
	err := s.pool.QueryRow(ctx, `
		SELECT t.purpose, u.id, u.email, u.display_name, u.is_root, u.disabled_at, u.created_at
		FROM password_tokens t JOIN users u ON u.id = t.user_id
		WHERE t.token_hash = $1 AND t.expires_at > now() AND u.disabled_at IS NULL AND NOT u.is_root`,
		tokenHash).Scan(&l.Purpose, &l.User.ID, &l.User.Email, &l.User.DisplayName, &l.User.IsRoot, &l.User.DisabledAt, &l.User.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return l, ErrNotFound
	}
	return l, err
}

// signOutEverywhere ends a user's browser sessions, revokes every OAuth grant, discards
// unused authorization codes and deletes every personal access token, so MCP clients
// must sign in again or be given a new token. Codes go because exchanging one creates a
// new grant, which would outlive the reset; tokens go because whoever held the old
// credentials may have used them to obtain one. A reset is meant to leave nothing of
// theirs working.
func signOutEverywhere(ctx context.Context, tx pgx.Tx, userID string) error {
	for _, q := range []string{
		`DELETE FROM web_sessions WHERE user_id = $1`,
		`UPDATE oauth_grants SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`,
		`DELETE FROM oauth_codes WHERE user_id = $1`,
		`DELETE FROM personal_tokens WHERE user_id = $1`,
	} {
		if _, err := tx.Exec(ctx, q, userID); err != nil {
			return err
		}
	}
	return nil
}

// SetPasswordWithToken consumes a one-time link and sets the user's password, in one
// transaction. It clears the password lockout (not the second-factor one) and signs the
// user out everywhere: browsers, MCP clients and personal access tokens alike. It
// returns ErrNotFound if the link is unknown, used or expired.
func (s *Store) SetPasswordWithToken(ctx context.Context, tokenHash []byte, passwordHash string) (PasswordLink, error) {
	var l PasswordLink
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			DELETE FROM password_tokens t USING users u
			WHERE t.token_hash = $1 AND u.id = t.user_id
				AND t.expires_at > now() AND u.disabled_at IS NULL AND NOT u.is_root
			RETURNING t.purpose, u.id, u.email, u.display_name, u.is_root, u.disabled_at, u.created_at`,
			tokenHash).Scan(&l.Purpose, &l.User.ID, &l.User.Email, &l.User.DisplayName, &l.User.IsRoot, &l.User.DisabledAt, &l.User.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO password_credentials (user_id, password_hash) VALUES ($1, $2)
			ON CONFLICT (user_id) DO UPDATE SET password_hash = EXCLUDED.password_hash,
				failed_attempts = 0, locked_until = NULL, updated_at = now()`,
			l.User.ID, passwordHash); err != nil {
			return err
		}
		return signOutEverywhere(ctx, tx, l.User.ID)
	})
	return l, err
}

// ResetFactors removes every second factor of a user other than root, with pending
// e-mail codes and the second-factor lockout, and signs the user out everywhere,
// personal access tokens included. The user's next password sign-in then asks for a new
// factor. Root is reset from the server shell.
func (s *Store) ResetFactors(ctx context.Context, userID string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var isRoot bool
		err := tx.QueryRow(ctx, `SELECT is_root FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(&isRoot)
		if errors.Is(err, pgx.ErrNoRows) || isRoot {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		for _, q := range []string{
			`DELETE FROM mfa_factors WHERE user_id = $1`,
			`DELETE FROM email_otps WHERE user_id = $1`,
			`UPDATE password_credentials SET mfa_failed_attempts = 0, mfa_locked_until = NULL, updated_at = now() WHERE user_id = $1`,
		} {
			if _, err := tx.Exec(ctx, q, userID); err != nil {
				return err
			}
		}
		return signOutEverywhere(ctx, tx, userID)
	})
}

// Password states of a user, as shown to administrators.
const (
	PasswordSet     = "set"     // the user can sign in with a password
	PasswordInvited = "invited" // an invitation is pending
)

// PasswordStates returns, for each user with a password or a pending invitation, which
// of the two applies. Users without either are absent.
func (s *Store) PasswordStates(ctx context.Context) (map[string]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT user_id, 'set' FROM password_credentials
		UNION ALL
		SELECT user_id, 'invited' FROM password_tokens t
		WHERE purpose = 'invite' AND expires_at > now()
			AND NOT EXISTS (SELECT 1 FROM password_credentials c WHERE c.user_id = t.user_id)`)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	var id, state string
	_, err = pgx.ForEachRow(rows, []any{&id, &state}, func() error {
		out[id] = state
		return nil
	})
	return out, err
}
