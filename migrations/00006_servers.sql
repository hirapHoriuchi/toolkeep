-- +goose Up
-- Upstream MCP servers registered in the admin UI. Servers from the configuration file
-- are not stored here. definition is the server's configuration without secrets;
-- secrets holds the sealed secret header values and OAuth client secret.
CREATE TABLE upstream_servers (
    name       text        PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    definition jsonb       NOT NULL,
    secrets    bytea,
    enabled    boolean     NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Bumped on every change to upstream_servers, so each replica can reload its pool.
ALTER TABLE instance ADD COLUMN servers_version bigint NOT NULL DEFAULT 1;

-- +goose Down
ALTER TABLE instance DROP COLUMN servers_version;
DROP TABLE upstream_servers;
