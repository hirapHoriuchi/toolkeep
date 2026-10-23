-- +goose Up
-- A user's own credentials for an upstream server: an OAuth token set or API-key
-- headers, sealed with the gateway key and bound to the user and server.
CREATE TABLE upstream_connections (
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    server     text        NOT NULL,
    kind       text        NOT NULL CHECK (kind IN ('oauth', 'headers')),
    secret     bytea       NOT NULL,
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, server)
);
CREATE INDEX upstream_connections_server ON upstream_connections (server, updated_at DESC);

-- The gateway's own client registration at an upstream's authorization server, made
-- through dynamic client registration the first time anyone connects.
CREATE TABLE upstream_oauth_clients (
    server        text        PRIMARY KEY,
    issuer        text        NOT NULL,
    client_id     text        NOT NULL,
    client_secret bytea,
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE upstream_oauth_clients;
DROP TABLE upstream_connections;
