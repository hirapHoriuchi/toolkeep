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

-- Access and refresh tokens, stored as hashes. Refresh tokens rotate on every use; all
-- tokens issued from one authorization share family_id, so reuse of an old refresh
-- token revokes the whole family.
CREATE TABLE oauth_tokens (
    token_hash bytea       PRIMARY KEY,
    kind       text        NOT NULL CHECK (kind IN ('access', 'refresh')),
    family_id  uuid        NOT NULL,
    client_id  text        NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    resource   text        NOT NULL,
    scope      text        NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    revoked_at timestamptz
);
CREATE INDEX oauth_tokens_family ON oauth_tokens (family_id);
CREATE INDEX oauth_tokens_user ON oauth_tokens (user_id);
CREATE INDEX oauth_tokens_expires ON oauth_tokens (expires_at);

-- +goose Down
DROP TABLE oauth_tokens;
DROP TABLE oauth_codes;
DROP TABLE oauth_consents;
DROP TABLE oauth_clients;
