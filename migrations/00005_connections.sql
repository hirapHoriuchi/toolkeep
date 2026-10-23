-- +goose Up
-- A user's own credentials for an upstream server: an OAuth token set or API-key
-- headers, sealed with the gateway key and bound to the user and server. revision grows
-- on every change, so a late rejection of an old credential cannot remove a newer one.
CREATE TABLE upstream_connections (
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    server     text        NOT NULL,
    kind       text        NOT NULL CHECK (kind IN ('oauth', 'headers')),
    secret     bytea       NOT NULL,
    revision   bigint      NOT NULL DEFAULT 1,
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, server)
);

-- The gateway's own client registration at an upstream's authorization server, made
-- through dynamic client registration the first time anyone connects. Keyed by issuer
-- too, so moving a server to another authorization server registers afresh.
CREATE TABLE upstream_oauth_clients (
    server        text        NOT NULL,
    issuer        text        NOT NULL,
    client_id     text        NOT NULL,
    client_secret bytea,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server, issuer)
);

-- +goose Down
DROP TABLE upstream_oauth_clients;
DROP TABLE upstream_connections;
