-- +goose Up
-- Users are registered by administrators; nobody signs up. Exactly one root user exists
-- once setup is complete. Root signs in with a password and a second factor; everyone
-- else signs in through an identity provider.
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

-- Root's password and two independent lockouts: wrong passwords, and wrong second-factor
-- answers. A correct password never clears the second-factor lockout.
CREATE TABLE root_credentials (
    user_id             uuid        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    password_hash       text        NOT NULL,
    failed_attempts     integer     NOT NULL DEFAULT 0,
    locked_until        timestamptz,
    mfa_failed_attempts integer     NOT NULL DEFAULT 0,
    mfa_locked_until    timestamptz,
    updated_at          timestamptz NOT NULL DEFAULT now()
);

-- Second factors. secret holds the encrypted TOTP seed; credential holds TOTP state or a
-- WebAuthn credential as JSON. E-mail codes need neither.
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

-- Browser sessions; only token hashes are stored.
--   enrollment     root without any second factor; may only register one
--   pending_mfa    root passed the password and must still pass a second factor
--   authenticated  fully signed in
-- mfa_verified_at records the last second-factor check, for changes that need a recent one.
CREATE TABLE web_sessions (
    token_hash      bytea       PRIMARY KEY,
    user_id         uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    state           text        NOT NULL CHECK (state IN ('enrollment', 'pending_mfa', 'authenticated')),
    mfa_verified_at timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL
);
CREATE INDEX web_sessions_user ON web_sessions (user_id);

-- One-time WebAuthn ceremonies, bound to the browser session that started them.
CREATE TABLE auth_ceremonies (
    id_hash      bytea       PRIMARY KEY,
    session_hash bytea       NOT NULL,
    purpose      text        NOT NULL CHECK (purpose IN ('webauthn_register', 'webauthn_login')),
    data         jsonb       NOT NULL,
    expires_at   timestamptz NOT NULL
);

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

-- The immutable account (issuer + subject) each user signed in with. The first sign-in
-- links it by e-mail; afterwards only that account can act as the user, so a later
-- change of e-mail address at the identity provider cannot take the user over.
CREATE TABLE user_identities (
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    issuer     text        NOT NULL,
    subject    text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, issuer)
);
CREATE UNIQUE INDEX user_identities_subject ON user_identities (issuer, subject);

-- One-time token that lets whoever can read the server log create the root user.
ALTER TABLE instance ADD COLUMN setup_token_hash bytea;

-- +goose Down
ALTER TABLE instance DROP COLUMN setup_token_hash;
DROP TABLE user_identities;
DROP TABLE identity_providers;
DROP TABLE auth_ceremonies;
DROP TABLE web_sessions;
DROP TABLE email_otps;
DROP TABLE mfa_factors;
DROP TABLE root_credentials;
DROP TABLE users;
