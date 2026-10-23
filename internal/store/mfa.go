package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Second-factor kinds.
const (
	FactorEmailOTP = "email_otp"
	FactorTOTP     = "totp"
	FactorWebAuthn = "webauthn"
)

// Factor is a registered second factor.
type Factor struct {
	ID         string          `db:"id"`
	UserID     string          `db:"user_id"`
	Kind       string          `db:"kind"`
	Label      string          `db:"label"`
	Secret     []byte          `db:"secret"`
	Credential json.RawMessage `db:"credential"`
	CreatedAt  time.Time       `db:"created_at"`
	LastUsedAt *time.Time      `db:"last_used_at"`
}

const factorColumns = `id, user_id, kind, label, secret, credential, created_at, last_used_at`

// AddFactor registers a second factor. secretFor, if set, receives the new row ID and
// returns the value to store in secret, so encryption can be bound to the row.
func (s *Store) AddFactor(ctx context.Context, userID, kind, label string, secretFor func(id string) []byte, credential json.RawMessage) (Factor, error) {
	var f Factor
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			INSERT INTO mfa_factors (user_id, kind, label, credential) VALUES ($1, $2, $3, $4)
			RETURNING `+factorColumns, userID, kind, label, credential)
		if f, err = one[Factor](rows, err); err != nil {
			if isUniqueViolation(err) {
				return ErrConflict
			}
			return err
		}
		if secretFor == nil {
			return nil
		}
		f.Secret = secretFor(f.ID)
		_, err = tx.Exec(ctx, `UPDATE mfa_factors SET secret = $2 WHERE id = $1`, f.ID, f.Secret)
		return err
	})
	return f, err
}

// Factors lists a user's second factors, oldest first.
func (s *Store) Factors(ctx context.Context, userID string) ([]Factor, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+factorColumns+` FROM mfa_factors WHERE user_id = $1 ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Factor])
}

// UpdateFactorCredential stores a WebAuthn credential after use (its sign counter changes).
func (s *Store) UpdateFactorCredential(ctx context.Context, id string, credential json.RawMessage) error {
	_, err := s.pool.Exec(ctx, `UPDATE mfa_factors SET credential = $2, last_used_at = now() WHERE id = $1`, id, credential)
	return err
}

// TouchFactor records that a factor was used.
func (s *Store) TouchFactor(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `UPDATE mfa_factors SET last_used_at = now() WHERE id = $1`, id)
	return err
}

// DeleteFactor removes a factor, refusing to remove the user's last one.
func (s *Store) DeleteFactor(ctx context.Context, userID, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var n int
		// Lock the user's factors so two concurrent deletes cannot remove the last two.
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM mfa_factors WHERE user_id = $1 FOR UPDATE) f`, userID).Scan(&n); err != nil {
			return err
		}
		if n <= 1 {
			return ErrLastFactor
		}
		tag, err := tx.Exec(ctx, `DELETE FROM mfa_factors WHERE id = $1 AND user_id = $2`, id, userID)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

// SetEmailOTP stores a new one-time code hash for the user, replacing any previous one.
func (s *Store) SetEmailOTP(ctx context.Context, userID string, codeHash []byte, ttl time.Duration) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO email_otps (user_id, code_hash, expires_at) VALUES ($1, $2, now() + $3 * interval '1 second')
		ON CONFLICT (user_id) DO UPDATE SET code_hash = EXCLUDED.code_hash, attempts = 0, expires_at = EXCLUDED.expires_at`,
		userID, codeHash, seconds(ttl))
	return err
}

// CheckEmailOTP verifies a code. A correct code is consumed; after maxAttempts wrong
// guesses the code is discarded and a new one must be requested.
func (s *Store) CheckEmailOTP(ctx context.Context, userID string, codeHash []byte, maxAttempts int) (bool, error) {
	var ok bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var stored []byte
		var attempts int
		err := tx.QueryRow(ctx, `
			SELECT code_hash, attempts FROM email_otps WHERE user_id = $1 AND expires_at > now() FOR UPDATE`,
			userID).Scan(&stored, &attempts)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if equalHash(stored, codeHash) {
			ok = true
			_, err = tx.Exec(ctx, `DELETE FROM email_otps WHERE user_id = $1`, userID)
			return err
		}
		if attempts+1 >= maxAttempts {
			_, err = tx.Exec(ctx, `DELETE FROM email_otps WHERE user_id = $1`, userID)
		} else {
			_, err = tx.Exec(ctx, `UPDATE email_otps SET attempts = attempts + 1 WHERE user_id = $1`, userID)
		}
		return err
	})
	return ok, err
}

// CompleteMFA replaces a pending session with a fully signed-in one under a new token,
// so a token observed before the second factor is useless afterwards.
func (s *Store) CompleteMFA(ctx context.Context, oldHash, newHash []byte, ttl time.Duration) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var userID string
		err := tx.QueryRow(ctx, `
			DELETE FROM web_sessions WHERE token_hash = $1 AND mfa_pending AND expires_at > now()
			RETURNING user_id`, oldHash).Scan(&userID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO web_sessions (token_hash, user_id, mfa_pending, expires_at)
			VALUES ($1, $2, false, now() + $3 * interval '1 second')`, newHash, userID, seconds(ttl))
		return err
	})
}
