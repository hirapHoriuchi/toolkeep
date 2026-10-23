-- +goose Up
-- Users are registered by administrators; nobody signs up. Exactly one root user exists
-- once setup is complete. Root signs in with a password and a second factor; everyone
-- else signs in through an identity provider and is matched by e-mail address.
CREATE TABLE users (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    email        text        NOT NULL CHECK (email <> ''),
    display_name text        NOT NULL DEFAULT '',
    is_root      boolean     NOT NULL DEFAULT false,
    disabled_at  timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_key ON users (lower(email));
CREATE UNIQUE INDEX users_single_root ON users (is_root) WHERE is_root;

CREATE TABLE root_credentials (
    user_id         uuid        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    password_hash   text        NOT NULL,
    failed_attempts integer     NOT NULL DEFAULT 0,
    locked_until    timestamptz,
    updated_at      timestamptz NOT NULL DEFAULT now()
);

-- Second factors. secret holds the encrypted TOTP seed; credential holds a WebAuthn
-- credential as JSON. E-mail OTP needs neither.
CREATE TABLE mfa_factors (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind         text        NOT NULL CHECK (kind IN ('email_otp', 'totp', 'webauthn')),
    label        text        NOT NULL DEFAULT '',
    secret       bytea,
    credential   jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz
);
CREATE INDEX mfa_factors_user ON mfa_factors (user_id);
CREATE UNIQUE INDEX mfa_factors_one_email_otp ON mfa_factors (user_id) WHERE kind = 'email_otp';

CREATE TABLE email_otps (
    user_id    uuid        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    code_hash  bytea       NOT NULL,
    attempts   integer     NOT NULL DEFAULT 0,
    expires_at timestamptz NOT NULL
);

-- Browser sessions for the login, consent and admin pages. Only token hashes are stored.
CREATE TABLE web_sessions (
    token_hash   bytea       PRIMARY KEY,
    user_id      uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    mfa_pending  boolean     NOT NULL DEFAULT false,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);
CREATE INDEX web_sessions_user ON web_sessions (user_id);

-- Identity providers for single sign-on, configured by administrators.
CREATE TABLE identity_providers (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    kind          text        NOT NULL CHECK (kind IN ('google', 'microsoft', 'oidc')),
    name          text        NOT NULL CHECK (name <> ''),
    issuer        text        NOT NULL,
    client_id     text        NOT NULL,
    client_secret bytea       NOT NULL,
    enabled       boolean     NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

-- One-time token that lets whoever can read the server log create the root user.
ALTER TABLE instance ADD COLUMN setup_token_hash bytea;

-- +goose Down
ALTER TABLE instance DROP COLUMN setup_token_hash;
DROP TABLE identity_providers;
DROP TABLE web_sessions;
DROP TABLE email_otps;
DROP TABLE mfa_factors;
DROP TABLE root_credentials;
DROP TABLE users;
