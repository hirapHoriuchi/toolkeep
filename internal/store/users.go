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

// UserByID finds a user by ID.
func (s *Store) UserByID(ctx context.Context, id string) (User, error) {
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
// sessions and revokes every OAuth token, so access stops immediately.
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
		if _, err := tx.Exec(ctx, `DELETE FROM web_sessions WHERE user_id = $1`, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE oauth_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, id)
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
		if _, err := tx.Exec(ctx, `INSERT INTO root_credentials (user_id, password_hash) VALUES ($1, $2)`, u.ID, passwordHash); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE instance SET setup_token_hash = NULL`)
		return err
	})
	return u, err
}

// RootCredential holds root's password hash and lockout state.
type RootCredential struct {
	PasswordHash   string     `db:"password_hash"`
	FailedAttempts int        `db:"failed_attempts"`
	LockedUntil    *time.Time `db:"locked_until"`
}

// RootCredential returns the credential of the root user.
func (s *Store) RootCredential(ctx context.Context, userID string) (RootCredential, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT password_hash, failed_attempts, locked_until FROM root_credentials WHERE user_id = $1`, userID)
	return one[RootCredential](rows, err)
}

// RecordRootLogin updates the lockout state after a password attempt. After maxFailures
// consecutive failures the account is locked for lockFor.
func (s *Store) RecordRootLogin(ctx context.Context, userID string, success bool, maxFailures int, lockFor time.Duration) error {
	if success {
		_, err := s.pool.Exec(ctx,
			`UPDATE root_credentials SET failed_attempts = 0, locked_until = NULL WHERE user_id = $1`, userID)
		return err
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE root_credentials SET
			failed_attempts = CASE WHEN failed_attempts + 1 >= $2 THEN 0 ELSE failed_attempts + 1 END,
			locked_until    = CASE WHEN failed_attempts + 1 >= $2 THEN now() + $3 * interval '1 second' ELSE locked_until END
		WHERE user_id = $1`, userID, maxFailures, int64(lockFor.Seconds()))
	return err
}

// SetRootPassword replaces root's password and clears the lockout.
func (s *Store) SetRootPassword(ctx context.Context, userID, passwordHash string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE root_credentials SET password_hash = $2, failed_attempts = 0, locked_until = NULL, updated_at = now()
		WHERE user_id = $1`, userID, passwordHash)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// Now returns the database clock, which all expiry checks use.
func (s *Store) Now(ctx context.Context) (time.Time, error) {
	var now time.Time
	err := s.pool.QueryRow(ctx, `SELECT now()`).Scan(&now)
	return now, err
}
