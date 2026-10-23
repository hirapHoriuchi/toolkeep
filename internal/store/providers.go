package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Identity provider kinds.
const (
	ProviderGoogle    = "google"
	ProviderMicrosoft = "microsoft"
	ProviderOIDC      = "oidc"
)

// Provider is a single sign-on identity provider. ClientSecret is encrypted.
type Provider struct {
	ID           string `db:"id"`
	Kind         string `db:"kind"`
	Name         string `db:"name"`
	Issuer       string `db:"issuer"`
	ClientID     string `db:"client_id"`
	ClientSecret []byte `db:"client_secret"`
	Enabled      bool   `db:"enabled"`
}

const providerColumns = `id, kind, name, issuer, client_id, client_secret, enabled`

// ProviderInput is what an administrator supplies. sealSecret encrypts the client
// secret for the row ID; it is nil when the secret is left unchanged.
type ProviderInput struct {
	Kind, Name, Issuer, ClientID string
	Enabled                      bool
	SealSecret                   func(id string) []byte
}

// CreateProvider adds an identity provider.
func (s *Store) CreateProvider(ctx context.Context, in ProviderInput) (Provider, error) {
	var p Provider
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			INSERT INTO identity_providers (kind, name, issuer, client_id, client_secret, enabled)
			VALUES ($1, $2, $3, $4, '', $5) RETURNING `+providerColumns,
			in.Kind, in.Name, in.Issuer, in.ClientID, in.Enabled)
		if p, err = one[Provider](rows, err); err != nil {
			return err
		}
		p.ClientSecret = in.SealSecret(p.ID)
		_, err = tx.Exec(ctx, `UPDATE identity_providers SET client_secret = $2 WHERE id = $1`, p.ID, p.ClientSecret)
		return err
	})
	return p, err
}

// UpdateProvider changes a provider; the secret is replaced only if SealSecret is set.
// check, if given, vets the change against the provider as stored, under a row lock.
func (s *Store) UpdateProvider(ctx context.Context, id string, in ProviderInput, check ...func(old Provider) error) error {
	var secret []byte
	if in.SealSecret != nil {
		secret = in.SealSecret(id)
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+providerColumns+` FROM identity_providers WHERE id = $1 FOR UPDATE`, id)
		old, err := one[Provider](rows, err)
		if err != nil {
			return err
		}
		for _, c := range check {
			if err := c(old); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `
			UPDATE identity_providers SET kind = $2, name = $3, issuer = $4, client_id = $5, enabled = $6,
				client_secret = COALESCE($7, client_secret), updated_at = now()
			WHERE id = $1`, id, in.Kind, in.Name, in.Issuer, in.ClientID, in.Enabled, secret)
		return err
	})
}

// DeleteProvider removes a provider.
func (s *Store) DeleteProvider(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM identity_providers WHERE id = $1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// Provider returns one provider.
func (s *Store) Provider(ctx context.Context, id string) (Provider, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+providerColumns+` FROM identity_providers WHERE id = $1`, id)
	return one[Provider](rows, err)
}

// Providers lists providers by name; enabledOnly limits the list to those shown at login.
func (s *Store) Providers(ctx context.Context, enabledOnly bool) ([]Provider, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+providerColumns+` FROM identity_providers WHERE enabled OR NOT $1 ORDER BY name`, enabledOnly)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Provider])
}
