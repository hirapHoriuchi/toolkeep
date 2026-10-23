-- +goose Up
-- IAM-style access control. Groups say who, tool sets say what, and policies say what
-- is allowed or denied; policies are attached to groups or to individual users.
CREATE TABLE groups (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text        NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'),
    description text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE group_members (
    group_id uuid NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    user_id  uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX group_members_user ON group_members (user_id);

-- Items are patterns such as "wiki/*" or "wiki/get_*" (server/tool, * matches anything).
CREATE TABLE toolsets (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text        NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
    description text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE toolset_items (
    toolset_id uuid NOT NULL REFERENCES toolsets (id) ON DELETE CASCADE,
    pattern    text NOT NULL,
    PRIMARY KEY (toolset_id, pattern)
);

CREATE TABLE policies (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text        NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
    description text        NOT NULL DEFAULT '',
    document    jsonb       NOT NULL,
    builtin     boolean     NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE policy_attachments (
    policy_id      uuid NOT NULL REFERENCES policies (id) ON DELETE CASCADE,
    principal_type text NOT NULL CHECK (principal_type IN ('user', 'group')),
    principal_id   uuid NOT NULL,
    PRIMARY KEY (policy_id, principal_type, principal_id)
);
CREATE INDEX policy_attachments_principal ON policy_attachments (principal_type, principal_id);

-- Bumped on every change, so each replica can tell whether its in-memory copy is stale.
ALTER TABLE instance ADD COLUMN access_version bigint NOT NULL DEFAULT 1;

INSERT INTO policies (name, description, document, builtin) VALUES
    ('AdministratorAccess', 'Everything, including administration.',
     '{"statements":[{"effect":"Allow","actions":["*"],"resources":["*"]}]}', true),
    ('AllTools', 'Use every tool of every upstream server.',
     '{"statements":[{"effect":"Allow","actions":["mcp:CallTool"],"resources":["mgw:tool/*"]}]}', true);

-- +goose Down
ALTER TABLE instance DROP COLUMN access_version;
DROP TABLE policy_attachments;
DROP TABLE policies;
DROP TABLE toolset_items;
DROP TABLE toolsets;
DROP TABLE group_members;
DROP TABLE groups;
