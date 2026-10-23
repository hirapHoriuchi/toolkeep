-- +goose Up
-- Single-row table describing this installation. Later used for first-run setup state.
CREATE TABLE instance (
    id           boolean     PRIMARY KEY DEFAULT true CHECK (id),
    installed_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO instance DEFAULT VALUES;

-- +goose Down
DROP TABLE instance;
