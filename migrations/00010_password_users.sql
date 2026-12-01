-- +goose Up
-- Users other than root may also sign in with a password and a second factor. They are
-- still registered by administrators, who send an invitation; its link lets the user
-- choose a password. Nobody signs up. Root's credential row moves into the shared table.
ALTER TABLE root_credentials RENAME TO password_credentials;
ALTER TABLE password_credentials RENAME CONSTRAINT root_credentials_pkey TO password_credentials_pkey;
ALTER TABLE password_credentials RENAME CONSTRAINT root_credentials_user_id_fkey TO password_credentials_user_id_fkey;

-- One-time links e-mailed to a user: an invitation to choose a first password, or a
-- password reset. Only the token's hash is stored, and a new link replaces the old one.
CREATE TABLE password_tokens (
    user_id    uuid        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    token_hash bytea       NOT NULL UNIQUE,
    purpose    text        NOT NULL CHECK (purpose IN ('invite', 'reset')),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

-- +goose Down
DROP TABLE password_tokens;
DELETE FROM password_credentials WHERE user_id NOT IN (SELECT id FROM users WHERE is_root);
ALTER TABLE password_credentials RENAME CONSTRAINT password_credentials_user_id_fkey TO root_credentials_user_id_fkey;
ALTER TABLE password_credentials RENAME CONSTRAINT password_credentials_pkey TO root_credentials_pkey;
ALTER TABLE password_credentials RENAME TO root_credentials;
