-- +goose Up
-- OAuth clients (MCP clients such as Claude Code). id is a generated identifier for
-- dynamically registered clients, or the metadata document URL for CIMD clients.
CREATE TABLE oauth_clients (
    id            text        PRIMARY KEY,
    kind          text        NOT NULL CHECK (kind IN ('dcr', 'cimd')),
    name          text        NOT NULL DEFAULT '',
    redirect_uris text[]      NOT NULL,
    metadata      jsonb       NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    fetched_at    timestamptz NOT NULL DEFAULT now()
);

-- Clients a user has approved, so the consent page is shown only once per client.
CREATE TABLE oauth_consents (
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id  text        NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, client_id)
);

CREATE TABLE oauth_codes (
    code_hash      bytea       PRIMARY KEY,
    client_id      text        NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    user_id        uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    redirect_uri   text        NOT NULL,
    code_challenge text        NOT NULL,
    resource       text        NOT NULL,
    scope          text        NOT NULL DEFAULT '',
    expires_at     timestamptz NOT NULL
);

-- One row per authorization. Rotation, reuse detection and revocation all lock this row,
-- so a revoked grant can never gain a new token, whatever the interleaving.
CREATE TABLE oauth_grants (
    id         uuid        PRIMARY KEY,
    client_id  text        NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    resource   text        NOT NULL,
    scope      text        NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);
CREATE INDEX oauth_grants_user ON oauth_grants (user_id);

-- Access and refresh tokens of a grant, stored as hashes. Refresh tokens rotate on every
-- use; presenting a used one revokes the grant, as it suggests the token was stolen.
CREATE TABLE oauth_tokens (
    token_hash bytea       PRIMARY KEY,
    kind       text        NOT NULL CHECK (kind IN ('access', 'refresh')),
    grant_id   uuid        NOT NULL REFERENCES oauth_grants (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz
);
CREATE INDEX oauth_tokens_grant ON oauth_tokens (grant_id);
CREATE INDEX oauth_tokens_expires ON oauth_tokens (expires_at);

-- +goose Down
DROP TABLE oauth_tokens;
DROP TABLE oauth_grants;
DROP TABLE oauth_codes;
DROP TABLE oauth_consents;
DROP TABLE oauth_clients;
