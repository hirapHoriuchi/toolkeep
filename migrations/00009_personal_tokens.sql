-- +goose Up
-- Personal access tokens: bearer tokens a user creates for an MCP client that cannot
-- sign in with OAuth. A token acts as its owner, with exactly the owner's access, until
-- it expires, is revoked or the owner is disabled. Only the hash is stored.
CREATE TABLE personal_tokens (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         text        NOT NULL CHECK (name <> ''),
    token_hash   bytea       NOT NULL UNIQUE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    last_used_at timestamptz
);
CREATE INDEX personal_tokens_user ON personal_tokens (user_id);
CREATE INDEX personal_tokens_expires ON personal_tokens (expires_at);

-- +goose Down
DROP TABLE personal_tokens;
