package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

func equalHash(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

func seconds(d time.Duration) int64 { return int64(d.Seconds()) }

// Session states.
const (
	// SessionEnrollment is a password user without any second factor; it may only
	// register one.
	SessionEnrollment = "enrollment"
	// SessionPendingMFA is a password user after the password, before the second factor.
	SessionPendingMFA = "pending_mfa"
	// SessionAuthenticated is fully signed in.
	SessionAuthenticated = "authenticated"
)

// WebSession is a signed-in browser.
type WebSession struct {
	UserID        string     `db:"user_id"`
	State         string     `db:"state"`
	MFAVerifiedAt *time.Time `db:"mfa_verified_at"`
	ExpiresAt     time.Time  `db:"expires_at"`
}

// CreateSession stores a browser session in the given state.
func (s *Store) CreateSession(ctx context.Context, tokenHash []byte, userID, state string, ttl time.Duration) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO web_sessions (token_hash, user_id, state, expires_at)
		VALUES ($1, $2, $3, now() + $4 * interval '1 second')`, tokenHash, userID, state, seconds(ttl))
	return err
}

// Session returns an unexpired session of an active user.
func (s *Store) Session(ctx context.Context, tokenHash []byte) (WebSession, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT s.user_id, s.state, s.mfa_verified_at, s.expires_at
		FROM web_sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1 AND s.expires_at > now() AND u.disabled_at IS NULL`, tokenHash)
	return one[WebSession](rows, err)
}

// DeleteSession signs a browser out.
func (s *Store) DeleteSession(ctx context.Context, tokenHash []byte) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM web_sessions WHERE token_hash = $1`, tokenHash)
	return err
}

// CompleteMFA replaces a pending session with an authenticated one under a new token,
// so a token observed before the second factor is useless afterwards.
func (s *Store) CompleteMFA(ctx context.Context, oldHash, newHash []byte, ttl time.Duration) error {
	return s.promote(ctx, oldHash, newHash, SessionPendingMFA, ttl, false)
}

// CompleteEnrollment upgrades the enrollment session that registered a user's first
// second factor to an authenticated one under a new token, and ends every other enrollment
// session: they were obtained with the password alone.
func (s *Store) CompleteEnrollment(ctx context.Context, oldHash, newHash []byte, ttl time.Duration) error {
	return s.promote(ctx, oldHash, newHash, SessionEnrollment, ttl, true)
}

func (s *Store) promote(ctx context.Context, oldHash, newHash []byte, from string, ttl time.Duration, dropSiblings bool) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var userID string
		err := tx.QueryRow(ctx, `
			DELETE FROM web_sessions WHERE token_hash = $1 AND state = $2 AND expires_at > now()
			RETURNING user_id`, oldHash, from).Scan(&userID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if dropSiblings {
			if _, err := tx.Exec(ctx, `DELETE FROM web_sessions WHERE user_id = $1 AND state = $2`, userID, from); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO web_sessions (token_hash, user_id, state, mfa_verified_at, expires_at)
			VALUES ($1, $2, 'authenticated', now(), now() + $3 * interval '1 second')`, newHash, userID, seconds(ttl))
		return err
	})
}

// MarkMFAVerified records a fresh second-factor check on an authenticated session.
func (s *Store) MarkMFAVerified(ctx context.Context, tokenHash []byte) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE web_sessions SET mfa_verified_at = now()
		WHERE token_hash = $1 AND state = 'authenticated' AND expires_at > now()`, tokenHash)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// SaveCeremony stores a one-time WebAuthn ceremony bound to a browser session.
func (s *Store) SaveCeremony(ctx context.Context, idHash, sessionHash []byte, purpose string, data []byte, ttl time.Duration) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO auth_ceremonies (id_hash, session_hash, purpose, data, expires_at)
		VALUES ($1, $2, $3, $4, now() + $5 * interval '1 second')`, idHash, sessionHash, purpose, data, seconds(ttl))
	return err
}

// ConsumeCeremony deletes and returns a ceremony, but only for the session and purpose it
// was started for, so a captured response cannot be replayed into another session.
func (s *Store) ConsumeCeremony(ctx context.Context, idHash, sessionHash []byte, purpose string) ([]byte, error) {
	var data []byte
	err := s.pool.QueryRow(ctx, `
		DELETE FROM auth_ceremonies
		WHERE id_hash = $1 AND session_hash = $2 AND purpose = $3 AND expires_at > now()
		RETURNING data`, idHash, sessionHash, purpose).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return data, err
}

// DeleteExpired removes expired sessions, codes, ceremonies and tokens. It is safe to run often.
func (s *Store) DeleteExpired(ctx context.Context) error {
	for _, q := range []string{
		`DELETE FROM web_sessions WHERE expires_at < now()`,
		`DELETE FROM email_otps WHERE expires_at < now()`,
		`DELETE FROM auth_ceremonies WHERE expires_at < now()`,
		`DELETE FROM password_tokens WHERE expires_at < now()`,
		`DELETE FROM oauth_codes WHERE expires_at < now()`,
		`DELETE FROM oauth_tokens WHERE expires_at < now() - interval '1 day'`,
		`DELETE FROM personal_tokens WHERE expires_at < now() - interval '1 day'`,
		`DELETE FROM oauth_grants g WHERE (revoked_at IS NOT NULL OR NOT EXISTS (SELECT 1 FROM oauth_tokens t WHERE t.grant_id = g.id))
			AND created_at < now() - interval '1 day'`,
	} {
		if _, err := s.pool.Exec(ctx, q); err != nil {
			return err
		}
	}
	return nil
}
