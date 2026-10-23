-- +goose Up
-- generation changes whenever a registered server's destination or sign-in settings
-- change. Users' credentials and the gateway's client registrations are saved only for
-- the generation they were obtained under, so a sign-in that was in flight during the
-- change cannot store a credential for the new destination.
ALTER TABLE upstream_servers ADD COLUMN generation bigint NOT NULL DEFAULT 1;

-- +goose Down
ALTER TABLE upstream_servers DROP COLUMN generation;
