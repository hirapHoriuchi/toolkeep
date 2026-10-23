package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Querier reads within a transaction or from the pool.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Check vets an access change inside its transaction, after the lock that serializes
// access changes is held, so what it reads cannot change before the write. A non-nil
// error aborts the change.
type Check func(ctx context.Context, q Querier) error

// accessTx runs f in a transaction that serializes with other access changes and bumps
// the access version, so every replica reloads. checks run first, under the lock.
func (s *Store) accessTx(ctx context.Context, checks []Check, f func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT access_version FROM instance FOR UPDATE`); err != nil {
			return err
		}
		for _, c := range checks {
			if err := c(ctx, tx); err != nil {
				return err
			}
		}
		if err := f(tx); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE instance SET access_version = access_version + 1`)
		return err
	})
}

func notFoundIfNone(tagRows int64, err error) error {
	if err == nil && tagRows == 0 {
		return ErrNotFound
	}
	return err
}

// SaveGroup creates or updates a group (matched by id, or by name when id is empty) and
// replaces its members (user IDs). It returns the group ID.
func (s *Store) SaveGroup(ctx context.Context, id, name, description string, members []string, checks ...Check) (string, error) {
	err := s.accessTx(ctx, checks, func(tx pgx.Tx) error {
		var err error
		if id == "" {
			err = tx.QueryRow(ctx, `INSERT INTO groups (name, description) VALUES ($1, $2) RETURNING id`, name, description).Scan(&id)
		} else {
			var tag int64
			t, e := tx.Exec(ctx, `UPDATE groups SET name = $2, description = $3 WHERE id = $1`, id, name, description)
			tag, err = t.RowsAffected(), e
			err = notFoundIfNone(tag, err)
		}
		if isUniqueViolation(err) {
			return fmt.Errorf("group %q: %w", name, ErrConflict)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM group_members WHERE group_id = $1`, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO group_members (group_id, user_id) SELECT $1, unnest($2::uuid[]) ON CONFLICT DO NOTHING`, id, members)
		return err
	})
	return id, err
}

// DeleteGroup removes a group and its attachments.
func (s *Store) DeleteGroup(ctx context.Context, id string, checks ...Check) error {
	return s.accessTx(ctx, checks, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM policy_attachments WHERE principal_type = 'group' AND principal_id = $1`, id); err != nil {
			return err
		}
		t, err := tx.Exec(ctx, `DELETE FROM groups WHERE id = $1`, id)
		return notFoundIfNone(t.RowsAffected(), err)
	})
}

// toolsetPolicyPrefix names the policy managed for each tool set, which grants it. The
// group × tool set matrix attaches these policies. Custom policies may not use it.
const toolsetPolicyPrefix = "toolset-"

// ErrReservedName refuses custom policy names that managed policies use.
var ErrReservedName = errors.New(`policy names starting with "toolset-" are reserved for tool sets`)

// ReservedPolicyName reports whether a custom policy may not use name.
func ReservedPolicyName(name string) bool { return strings.HasPrefix(name, toolsetPolicyPrefix) }

// ToolsetPolicyName is the managed policy granting a tool set.
func ToolsetPolicyName(toolset string) string { return toolsetPolicyPrefix + toolset }

func toolsetPolicyDoc(toolset string) json.RawMessage {
	doc, _ := json.Marshal(map[string]any{"statements": []map[string]any{{
		"effect": "Allow", "actions": []string{"mcp:CallTool", "skill:Use"}, "resources": []string{"mgw:toolset/" + toolset},
	}}})
	return doc
}

// SaveToolset creates or updates a tool set and its items, and keeps its managed policy.
func (s *Store) SaveToolset(ctx context.Context, id, name, description string, items []string) (string, error) {
	err := s.accessTx(ctx, nil, func(tx pgx.Tx) error {
		var err error
		var oldName string
		if id == "" {
			err = tx.QueryRow(ctx, `INSERT INTO toolsets (name, description) VALUES ($1, $2) RETURNING id`, name, description).Scan(&id)
		} else {
			err = tx.QueryRow(ctx, `
				UPDATE toolsets t SET name = $2, description = $3 FROM toolsets old
				WHERE t.id = $1 AND old.id = t.id RETURNING old.name`, id, name, description).Scan(&oldName)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
		}
		if isUniqueViolation(err) {
			return fmt.Errorf("tool set %q: %w", name, ErrConflict)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM toolset_items WHERE toolset_id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO toolset_items (toolset_id, pattern) SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING`, id, items); err != nil {
			return err
		}
		if oldName != "" && oldName != name {
			if _, err := tx.Exec(ctx, `UPDATE policies SET name = $2, document = $3 WHERE name = $1 AND builtin`,
				ToolsetPolicyName(oldName), ToolsetPolicyName(name), toolsetPolicyDoc(name)); err != nil {
				return err
			}
		}
		// Only ever update a managed policy; a custom policy with the same name is a conflict.
		var pid string
		err = tx.QueryRow(ctx, `
			INSERT INTO policies (name, description, document, builtin) VALUES ($1, $2, $3, true)
			ON CONFLICT (name) DO UPDATE SET document = EXCLUDED.document WHERE policies.builtin
			RETURNING id`,
			ToolsetPolicyName(name), "Grants the tool set "+name+" (managed).", toolsetPolicyDoc(name)).Scan(&pid)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("policy %q: %w", ToolsetPolicyName(name), ErrConflict)
		}
		return err
	})
	return id, err
}

// DeleteToolset removes a tool set and its managed policy.
func (s *Store) DeleteToolset(ctx context.Context, id string) error {
	return s.accessTx(ctx, nil, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(ctx, `DELETE FROM toolsets WHERE id = $1 RETURNING name`, id).Scan(&name); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM policies WHERE name = $1 AND builtin`, ToolsetPolicyName(name))
		return err
	})
}

// SavePolicy creates or updates a custom policy. The document must be validated by the caller.
func (s *Store) SavePolicy(ctx context.Context, id, name, description string, doc json.RawMessage, checks ...Check) (string, error) {
	if ReservedPolicyName(name) {
		return "", ErrReservedName
	}
	err := s.accessTx(ctx, checks, func(tx pgx.Tx) error {
		var err error
		if id == "" {
			err = tx.QueryRow(ctx, `INSERT INTO policies (name, description, document) VALUES ($1, $2, $3) RETURNING id`, name, description, doc).Scan(&id)
		} else {
			var builtin bool
			if err := tx.QueryRow(ctx, `SELECT builtin FROM policies WHERE id = $1 FOR UPDATE`, id).Scan(&builtin); errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			} else if err != nil {
				return err
			}
			if builtin {
				return ErrBuiltin
			}
			_, err = tx.Exec(ctx, `UPDATE policies SET name = $2, description = $3, document = $4, updated_at = now() WHERE id = $1`, id, name, description, doc)
		}
		if isUniqueViolation(err) {
			return fmt.Errorf("policy %q: %w", name, ErrConflict)
		}
		return err
	})
	return id, err
}

// DeletePolicy removes a custom policy and its attachments.
func (s *Store) DeletePolicy(ctx context.Context, id string, checks ...Check) error {
	return s.accessTx(ctx, checks, func(tx pgx.Tx) error {
		var builtin bool
		if err := tx.QueryRow(ctx, `SELECT builtin FROM policies WHERE id = $1`, id).Scan(&builtin); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if builtin {
			return ErrBuiltin
		}
		_, err := tx.Exec(ctx, `DELETE FROM policies WHERE id = $1`, id)
		return err
	})
}

// SetAttachment attaches or detaches a policy for a user or group.
func (s *Store) SetAttachment(ctx context.Context, a Attachment, attached bool, checks ...Check) error {
	if a.PrincipalType != PrincipalUser && a.PrincipalType != PrincipalGroup {
		return fmt.Errorf("unknown principal type %q", a.PrincipalType)
	}
	return s.accessTx(ctx, checks, func(tx pgx.Tx) error {
		var exists bool
		table := "groups"
		if a.PrincipalType == PrincipalUser {
			table = "users"
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+table+` WHERE id = $1)`, a.PrincipalID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		if attached {
			_, err := tx.Exec(ctx, `
				INSERT INTO policy_attachments (policy_id, principal_type, principal_id) VALUES ($1, $2, $3)
				ON CONFLICT DO NOTHING`, a.PolicyID, a.PrincipalType, a.PrincipalID)
			if isForeignKeyViolation(err) {
				return ErrNotFound
			}
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM policy_attachments WHERE policy_id = $1 AND principal_type = $2 AND principal_id = $3`,
			a.PolicyID, a.PrincipalType, a.PrincipalID)
		return err
	})
}

func isForeignKeyViolation(err error) bool {
	var pgErr interface{ SQLState() string }
	return errors.As(err, &pgErr) && pgErr.SQLState() == "23503"
}

// GroupPolicies returns the documents of every policy attached to a group.
func GroupPolicies(ctx context.Context, q Querier, groupID string) ([]json.RawMessage, error) {
	rows, err := q.Query(ctx, `
		SELECT p.document FROM policy_attachments a JOIN policies p ON p.id = a.policy_id
		WHERE a.principal_type = 'group' AND a.principal_id = $1`, groupID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[json.RawMessage])
}

// PolicyDocument returns one policy's document.
func PolicyDocument(ctx context.Context, q Querier, id string) (json.RawMessage, error) {
	var doc json.RawMessage
	err := q.QueryRow(ctx, `SELECT document FROM policies WHERE id = $1`, id).Scan(&doc)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return doc, err
}
