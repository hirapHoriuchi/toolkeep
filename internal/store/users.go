package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Errors shared by store methods.
var (
	ErrNotFound  = errors.New("not found")
	ErrConflict  = errors.New("already exists")
	ErrSetupDone = errors.New("setup has already been completed")
	// ErrLastFactor prevents removing the only second factor.
	ErrLastFactor = errors.New("cannot remove the last second factor")
)

// User is a person who can sign in.
type User struct {
	ID          string     `db:"id"`
	Email       string     `db:"email"`
	DisplayName string     `db:"display_name"`
	IsRoot      bool       `db:"is_root"`
	DisabledAt  *time.Time `db:"disabled_at"`
	CreatedAt   time.Time  `db:"created_at"`
}

// Active reports whether the user may sign in.
func (u User) Active() bool { return u.DisabledAt == nil }

const userColumns = `id, email, display_name, is_root, disabled_at, created_at`

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func one[T any](rows pgx.Rows, err error) (T, error) {
	var zero T
	if err != nil {
		return zero, err
	}
	v, err := pgx.CollectOneRow(rows, pgx.RowToStructByName[T])
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrNotFound
	}
	return v, err
}

// CreateUser registers a non-root user. E-mail addresses are unique, ignoring case.
func (s *Store) CreateUser(ctx context.Context, email, displayName string) (User, error) {
	rows, err := s.pool.Query(ctx,
		`INSERT INTO users (email, display_name) VALUES ($1, $2) RETURNING `+userColumns, email, displayName)
	u, err := one[User](rows, err)
	if isUniqueViolation(err) {
		return User{}, fmt.Errorf("user %s: %w", email, ErrConflict)
	}
	return u, err
}

// UserByEmail finds a user by e-mail address, ignoring case.
func (s *Store) UserByEmail(ctx context.Context, email string) (User, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+userColumns+` FROM users WHERE lower(email) = lower($1)`, email)
	return one[User](rows, err)
}

// UserByID finds a user by ID. A malformed ID finds no one.
func (s *Store) UserByID(ctx context.Context, id string) (User, error) {
	if !uuidPattern.MatchString(id) {
		return User{}, ErrNotFound
	}
	rows, err := s.pool.Query(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1`, id)
	return one[User](rows, err)
}

// ListUsers returns all users ordered by e-mail.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+userColumns+` FROM users ORDER BY lower(email)`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[User])
}

// SetUserDisabled disables or re-enables a user. Disabling also ends the user's browser
// sessions, discards any pending password link and unused authorization codes, and
// revokes every OAuth token, so access stops immediately and an old code cannot be
// exchanged once the user is enabled again.
func (s *Store) SetUserDisabled(ctx context.Context, id string, disabled bool) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE users SET disabled_at = CASE WHEN $2 THEN now() END, updated_at = now() WHERE id = $1 AND NOT is_root`,
			id, disabled)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if !disabled {
			return nil
		}
		for _, q := range []string{
			`DELETE FROM web_sessions WHERE user_id = $1`,
			`DELETE FROM password_tokens WHERE user_id = $1`,
			`DELETE FROM oauth_codes WHERE user_id = $1`,
		} {
			if _, err := tx.Exec(ctx, q, id); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE oauth_grants SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, id)
		return err
	})
}

// RootExists reports whether setup has created the root user.
func (s *Store) RootExists(ctx context.Context) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE is_root)`).Scan(&exists)
	return exists, err
}

// SetSetupToken stores the hash of a new setup token, replacing any previous one.
func (s *Store) SetSetupToken(ctx context.Context, hash []byte) error {
	_, err := s.pool.Exec(ctx, `UPDATE instance SET setup_token_hash = $1`, hash)
	return err
}

// CreateRoot consumes the setup token and creates the root user with its password, in
// one transaction. It fails with ErrSetupDone if a root user exists, and ErrNotFound if
// the token does not match.
func (s *Store) CreateRoot(ctx context.Context, tokenHash []byte, email, passwordHash string) (User, error) {
	var u User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Lock the instance row so two concurrent setups cannot both succeed.
		var stored []byte
		if err := tx.QueryRow(ctx, `SELECT setup_token_hash FROM instance FOR UPDATE`).Scan(&stored); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE is_root)`).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrSetupDone
		}
		if stored == nil || !equalHash(stored, tokenHash) {
			return ErrNotFound
		}
		rows, err := tx.Query(ctx,
			`INSERT INTO users (email, display_name, is_root) VALUES ($1, 'root', true) RETURNING `+userColumns, email)
		if u, err = one[User](rows, err); err != nil {
			if isUniqueViolation(err) {
				return fmt.Errorf("user %s: %w", email, ErrConflict)
			}
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO password_credentials (user_id, password_hash) VALUES ($1, $2)`, u.ID, passwordHash); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE instance SET setup_token_hash = NULL`)
		return err
	})
	return u, err
}

// PasswordCredential holds a user's password hash and both lockouts. Root always has
// one; other users have one once they have accepted an invitation.
type PasswordCredential struct {
	PasswordHash   string     `db:"password_hash"`
	LockedUntil    *time.Time `db:"locked_until"`
	MFALockedUntil *time.Time `db:"mfa_locked_until"`
}

// PasswordCredential returns a user's password credential, or ErrNotFound if the user
// has no password.
func (s *Store) PasswordCredential(ctx context.Context, userID string) (PasswordCredential, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT password_hash, locked_until, mfa_locked_until FROM password_credentials WHERE user_id = $1`, userID)
	return one[PasswordCredential](rows, err)
}

// Lockout settings: after Max consecutive failures, the step is locked for For.
type Lockout struct {
	Max int
	For time.Duration
}

// RecordPasswordFailure counts a wrong password, locking the password step when
// the limit is reached.
func (s *Store) RecordPasswordFailure(ctx context.Context, userID string, l Lockout) error {
	return s.recordFailure(ctx, userID, l, "failed_attempts", "locked_until")
}

// RecordMFAFailure counts a wrong second-factor answer. Unlike the password counter it
// is only cleared by a completed sign-in, so re-entering the password cannot reset it.
func (s *Store) RecordMFAFailure(ctx context.Context, userID string, l Lockout) error {
	return s.recordFailure(ctx, userID, l, "mfa_failed_attempts", "mfa_locked_until")
}

func (s *Store) recordFailure(ctx context.Context, userID string, l Lockout, counter, until string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE password_credentials SET
			`+counter+` = CASE WHEN `+counter+` + 1 >= $2 THEN 0 ELSE `+counter+` + 1 END,
			`+until+`   = CASE WHEN `+counter+` + 1 >= $2 THEN now() + $3 * interval '1 second' ELSE `+until+` END
		WHERE user_id = $1`, userID, l.Max, seconds(l.For))
	return err
}

// ResetPasswordFailures clears the password counter after a correct password.
func (s *Store) ResetPasswordFailures(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx, `UPDATE password_credentials SET failed_attempts = 0, locked_until = NULL WHERE user_id = $1`, userID)
	return err
}

// ResetAllFailures clears both counters once sign-in has fully succeeded.
func (s *Store) ResetAllFailures(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE password_credentials SET failed_attempts = 0, locked_until = NULL, mfa_failed_attempts = 0, mfa_locked_until = NULL
		WHERE user_id = $1`, userID)
	return err
}

// SetupTokenMatches reports whether a setup token is pending and matches, without
// consuming it. It lets setup reject wrong tokens before any expensive hashing.
func (s *Store) SetupTokenMatches(ctx context.Context, tokenHash []byte) (bool, error) {
	var stored []byte
	if err := s.pool.QueryRow(ctx, `SELECT setup_token_hash FROM instance`).Scan(&stored); err != nil {
		return false, err
	}
	return stored != nil && equalHash(stored, tokenHash), nil
}

// ResetRoot is the last-resort recovery run from the server shell: it sets a new root
// password, clears lockouts, signs root out everywhere and discards pending codes and
// ceremonies. With removeFactors, it also deletes every second factor, so root must
// enrol a new one at the next sign-in.
func (s *Store) ResetRoot(ctx context.Context, passwordHash string, removeFactors bool) (User, error) {
	var u User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+userColumns+` FROM users WHERE is_root`)
		if u, err = one[User](rows, err); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE password_credentials SET password_hash = $2, failed_attempts = 0, locked_until = NULL,
				mfa_failed_attempts = 0, mfa_locked_until = NULL, updated_at = now() WHERE user_id = $1`,
			u.ID, passwordHash); err != nil {
			return err
		}
		for _, q := range []string{
			`DELETE FROM web_sessions WHERE user_id = $1`,
			`DELETE FROM email_otps WHERE user_id = $1`,
		} {
			if _, err := tx.Exec(ctx, q, u.ID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM auth_ceremonies`); err != nil {
			return err
		}
		if removeFactors {
			_, err = tx.Exec(ctx, `DELETE FROM mfa_factors WHERE user_id = $1`, u.ID)
		}
		return err
	})
	return u, err
}

// Now returns the database clock, which all expiry checks use.
func (s *Store) Now(ctx context.Context) (time.Time, error) {
	var now time.Time
	err := s.pool.QueryRow(ctx, `SELECT now()`).Scan(&now)
	return now, err
}
