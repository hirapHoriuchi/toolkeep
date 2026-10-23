package store

import (
	"context"
	"crypto/subtle"
	"time"
)

func equalHash(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

func seconds(d time.Duration) int64 { return int64(d.Seconds()) }

// WebSession is a signed-in browser.
type WebSession struct {
	UserID     string    `db:"user_id"`
	MFAPending bool      `db:"mfa_pending"`
	ExpiresAt  time.Time `db:"expires_at"`
}

// CreateSession stores a browser session. mfaPending marks a root session that has passed
// the password check but not yet the second factor.
func (s *Store) CreateSession(ctx context.Context, tokenHash []byte, userID string, mfaPending bool, ttl time.Duration) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO web_sessions (token_hash, user_id, mfa_pending, expires_at)
		VALUES ($1, $2, $3, now() + $4 * interval '1 second')`, tokenHash, userID, mfaPending, seconds(ttl))
	return err
}

// Session returns an unexpired session for an active user.
func (s *Store) Session(ctx context.Context, tokenHash []byte) (WebSession, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT s.user_id, s.mfa_pending, s.expires_at
		FROM web_sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1 AND s.expires_at > now() AND u.disabled_at IS NULL`, tokenHash)
	return one[WebSession](rows, err)
}

// DeleteSession signs a browser out.
func (s *Store) DeleteSession(ctx context.Context, tokenHash []byte) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM web_sessions WHERE token_hash = $1`, tokenHash)
	return err
}

// DeleteExpired removes expired sessions, codes and tokens. It is safe to run often.
func (s *Store) DeleteExpired(ctx context.Context) error {
	for _, q := range []string{
		`DELETE FROM web_sessions WHERE expires_at < now()`,
		`DELETE FROM email_otps WHERE expires_at < now()`,
		`DELETE FROM oauth_codes WHERE expires_at < now()`,
		`DELETE FROM oauth_tokens WHERE expires_at < now() - interval '1 day'`,
	} {
		if _, err := s.pool.Exec(ctx, q); err != nil {
			return err
		}
	}
	return nil
}
