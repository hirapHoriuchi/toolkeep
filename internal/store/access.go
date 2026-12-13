package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// AccessData is every group, tool set, policy and attachment, read consistently.
type AccessData struct {
	Version     int64
	Groups      []Group
	Toolsets    []Toolset
	Policies    []Policy
	Attachments []Attachment
}

// Group is a set of users.
type Group struct {
	ID, Name, Description string
	Members               []string // user IDs
}

// Toolset is a named set of tool patterns such as "wiki/get_*".
type Toolset struct {
	ID, Name, Description string
	Items                 []string
}

// Policy is a named policy document.
type Policy struct {
	ID, Name, Description string
	Document              json.RawMessage
	Builtin               bool
}

// Principal types a policy can be attached to.
const (
	PrincipalUser  = "user"
	PrincipalGroup = "group"
)

// Attachment grants a policy to a user or group.
type Attachment struct {
	PolicyID, PrincipalType, PrincipalID string
}

// AccessVersion returns the counter that changes whenever access data changes.
func (s *Store) AccessVersion(ctx context.Context) (int64, error) {
	var v int64
	err := s.pool.QueryRow(ctx, `SELECT access_version FROM instance`).Scan(&v)
	return v, err
}

// LoadAccess reads all access data in one snapshot.
func (s *Store) LoadAccess(ctx context.Context) (AccessData, error) {
	var d AccessData
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT access_version FROM instance`).Scan(&d.Version); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT g.id, g.name, g.description, COALESCE(array_agg(m.user_id::text) FILTER (WHERE m.user_id IS NOT NULL), '{}')
			FROM groups g LEFT JOIN group_members m ON m.group_id = g.id
			GROUP BY g.id ORDER BY g.name`)
		if err != nil {
			return err
		}
		if d.Groups, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Group, error) {
			var g Group
			return g, r.Scan(&g.ID, &g.Name, &g.Description, &g.Members)
		}); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `
			SELECT t.id, t.name, t.description, COALESCE(array_agg(i.pattern ORDER BY i.pattern) FILTER (WHERE i.pattern IS NOT NULL), '{}')
			FROM toolsets t LEFT JOIN toolset_items i ON i.toolset_id = t.id
			GROUP BY t.id ORDER BY t.name`)
		if err != nil {
			return err
		}
		if d.Toolsets, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Toolset, error) {
			var t Toolset
			return t, r.Scan(&t.ID, &t.Name, &t.Description, &t.Items)
		}); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT id, name, description, document, builtin FROM policies ORDER BY name`)
		if err != nil {
			return err
		}
		if d.Policies, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Policy, error) {
			var p Policy
			return p, r.Scan(&p.ID, &p.Name, &p.Description, &p.Document, &p.Builtin)
		}); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT policy_id, principal_type, principal_id FROM policy_attachments`)
		if err != nil {
			return err
		}
		d.Attachments, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Attachment, error) {
			var a Attachment
			return a, r.Scan(&a.PolicyID, &a.PrincipalType, &a.PrincipalID)
		})
		return err
	})
	return d, err
}

// AccessConfig is access data addressed by names and e-mail addresses, as written by
// people in a configuration file.
type AccessConfig struct {
	Groups      []GroupConfig      `json:"groups,omitempty"`
	Toolsets    []ToolsetConfig    `json:"toolsets,omitempty"`
	Policies    []PolicyConfig     `json:"policies,omitempty"`
	Attachments []AttachmentConfig `json:"attachments,omitempty"`
}

// GroupConfig declares a group and its complete membership.
type GroupConfig struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Members     []string `json:"members"` // e-mail addresses
}

// ToolsetConfig declares a tool set and its complete list of patterns.
type ToolsetConfig struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Items       []string `json:"items"`
}

// PolicyConfig declares a policy.
type PolicyConfig struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Document    json.RawMessage `json:"document"`
}

// AttachmentConfig attaches a policy to exactly one of a group or a user.
type AttachmentConfig struct {
	Policy string `json:"policy"`
	Group  string `json:"group,omitempty"`
	User   string `json:"user,omitempty"` // e-mail address
}

// ErrBuiltin refuses changes to built-in policies.
var ErrBuiltin = errors.New("built-in policies cannot be changed or deleted")

// ApplyAccess makes the database match cfg in one transaction. Listed groups, tool sets
// and policies are created or replaced; listed attachments are added. With prune, every
// group, tool set, custom policy and attachment not listed is deleted, so cfg becomes
// the complete state. Policy documents must be validated by the caller.
func (s *Store) ApplyAccess(ctx context.Context, cfg AccessConfig, prune bool) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Serialize appliers and admin edits through the instance row.
		if _, err := tx.Exec(ctx, `SELECT access_version FROM instance FOR UPDATE`); err != nil {
			return err
		}
		userID := func(email string) (string, error) {
			var id string
			err := tx.QueryRow(ctx, `SELECT id FROM users WHERE lower(email) = lower($1)`, email).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return "", fmt.Errorf("user %s: %w", email, ErrNotFound)
			}
			return id, err
		}

		groupIDs := map[string]string{}
		for _, g := range cfg.Groups {
			var id string
			if err := tx.QueryRow(ctx, `
				INSERT INTO groups (name, description) VALUES ($1, $2)
				ON CONFLICT (name) DO UPDATE SET description = EXCLUDED.description RETURNING id`,
				g.Name, g.Description).Scan(&id); err != nil {
				return fmt.Errorf("group %q: %w", g.Name, err)
			}
			groupIDs[g.Name] = id
			if _, err := tx.Exec(ctx, `DELETE FROM group_members WHERE group_id = $1`, id); err != nil {
				return err
			}
			for _, email := range g.Members {
				uid, err := userID(email)
				if err != nil {
					return fmt.Errorf("group %q: %w", g.Name, err)
				}
				if _, err := tx.Exec(ctx, `INSERT INTO group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, uid); err != nil {
					return err
				}
			}
		}

		toolsetNames := []string{}
		for _, t := range cfg.Toolsets {
			var id string
			if err := tx.QueryRow(ctx, `
				INSERT INTO toolsets (name, description) VALUES ($1, $2)
				ON CONFLICT (name) DO UPDATE SET description = EXCLUDED.description RETURNING id`,
				t.Name, t.Description).Scan(&id); err != nil {
				return fmt.Errorf("toolset %q: %w", t.Name, err)
			}
			toolsetNames = append(toolsetNames, t.Name)
			if _, err := tx.Exec(ctx, `DELETE FROM toolset_items WHERE toolset_id = $1`, id); err != nil {
				return err
			}
			for _, item := range t.Items {
				if _, err := tx.Exec(ctx, `INSERT INTO toolset_items (toolset_id, pattern) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, item); err != nil {
					return err
				}
			}
			// Like tool sets made in the admin UI, give it the managed policy that the
			// access matrix attaches to groups.
			if _, err := tx.Exec(ctx, `
				INSERT INTO policies (name, description, document, builtin) VALUES ($1, $2, $3, true)
				ON CONFLICT (name) DO NOTHING`,
				ToolsetPolicyName(t.Name), "Grants the tool set "+t.Name+" (managed).", toolsetPolicyDoc(t.Name)); err != nil {
				return fmt.Errorf("toolset %q: %w", t.Name, err)
			}
		}

		policyNames := []string{}
		for _, p := range cfg.Policies {
			if ReservedPolicyName(p.Name) {
				return fmt.Errorf("policy %q: %w", p.Name, ErrReservedName)
			}
			var builtin bool
			err := tx.QueryRow(ctx, `SELECT builtin FROM policies WHERE name = $1`, p.Name).Scan(&builtin)
			if err == nil && builtin {
				return fmt.Errorf("policy %q: %w", p.Name, ErrBuiltin)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO policies (name, description, document) VALUES ($1, $2, $3)
				ON CONFLICT (name) DO UPDATE SET description = EXCLUDED.description, document = EXCLUDED.document, updated_at = now()`,
				p.Name, p.Description, p.Document); err != nil {
				return fmt.Errorf("policy %q: %w", p.Name, err)
			}
			policyNames = append(policyNames, p.Name)
		}

		type key struct{ policy, typ, principal string }
		keep := map[key]bool{}
		for _, a := range cfg.Attachments {
			if (a.Group == "") == (a.User == "") {
				return fmt.Errorf("attachment of %q: set exactly one of group or user", a.Policy)
			}
			var policyID string
			if err := tx.QueryRow(ctx, `SELECT id FROM policies WHERE name = $1`, a.Policy).Scan(&policyID); err != nil {
				return fmt.Errorf("attachment: policy %q: %w", a.Policy, ErrNotFound)
			}
			typ, principal := PrincipalGroup, ""
			if a.Group != "" {
				id, ok := groupIDs[a.Group]
				if !ok {
					if err := tx.QueryRow(ctx, `SELECT id FROM groups WHERE name = $1`, a.Group).Scan(&id); err != nil {
						return fmt.Errorf("attachment: group %q: %w", a.Group, ErrNotFound)
					}
				}
				principal = id
			} else {
				typ = PrincipalUser
				id, err := userID(a.User)
				if err != nil {
					return fmt.Errorf("attachment: %w", err)
				}
				principal = id
			}
			keep[key{policyID, typ, principal}] = true
			if _, err := tx.Exec(ctx, `
				INSERT INTO policy_attachments (policy_id, principal_type, principal_id) VALUES ($1, $2, $3)
				ON CONFLICT DO NOTHING`, policyID, typ, principal); err != nil {
				return err
			}
		}

		if prune {
			listedGroups := make([]string, 0, len(groupIDs))
			for name := range groupIDs {
				listedGroups = append(listedGroups, name)
			}
			for _, q := range []struct {
				sql  string
				keep []string
			}{
				{`DELETE FROM groups WHERE NOT (name = ANY($1))`, listedGroups},
				{`DELETE FROM toolsets WHERE NOT (name = ANY($1))`, toolsetNames},
				{`DELETE FROM policies WHERE NOT builtin AND NOT (name = ANY($1))`, policyNames},
			} {
				if _, err := tx.Exec(ctx, q.sql, q.keep); err != nil {
					return err
				}
			}
			// The managed policies of the tool sets just removed.
			if _, err := tx.Exec(ctx, `
				DELETE FROM policies p WHERE p.builtin AND starts_with(p.name, $1)
					AND NOT EXISTS (SELECT 1 FROM toolsets t WHERE $1 || t.name = p.name)`, toolsetPolicyPrefix); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `SELECT policy_id, principal_type, principal_id FROM policy_attachments`)
			if err != nil {
				return err
			}
			existing, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (key, error) {
				var k key
				return k, r.Scan(&k.policy, &k.typ, &k.principal)
			})
			if err != nil {
				return err
			}
			for _, k := range existing {
				if keep[k] {
					continue
				}
				if _, err := tx.Exec(ctx, `DELETE FROM policy_attachments WHERE policy_id = $1 AND principal_type = $2 AND principal_id = $3`,
					k.policy, k.typ, k.principal); err != nil {
					return err
				}
			}
		}
		// Attachments to users or groups that no longer exist are dead weight.
		if _, err := tx.Exec(ctx, `
			DELETE FROM policy_attachments a WHERE
				(a.principal_type = 'group' AND NOT EXISTS (SELECT 1 FROM groups g WHERE g.id = a.principal_id)) OR
				(a.principal_type = 'user'  AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = a.principal_id))`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE instance SET access_version = access_version + 1`)
		return err
	})
}

// ExportAccess returns the current access data as a configuration that ApplyAccess with
// prune would reproduce. Built-in policies are omitted; attachments to them are kept.
func (s *Store) ExportAccess(ctx context.Context) (AccessConfig, error) {
	d, err := s.LoadAccess(ctx)
	if err != nil {
		return AccessConfig{}, err
	}
	users, err := s.ListUsers(ctx)
	if err != nil {
		return AccessConfig{}, err
	}
	emails := map[string]string{}
	for _, u := range users {
		emails[u.ID] = u.Email
	}
	groupNames := map[string]string{}
	policyNames := map[string]string{}
	var cfg AccessConfig
	for _, g := range d.Groups {
		groupNames[g.ID] = g.Name
		gc := GroupConfig{Name: g.Name, Description: g.Description, Members: []string{}}
		for _, m := range g.Members {
			gc.Members = append(gc.Members, emails[m])
		}
		slices.Sort(gc.Members)
		cfg.Groups = append(cfg.Groups, gc)
	}
	for _, t := range d.Toolsets {
		cfg.Toolsets = append(cfg.Toolsets, ToolsetConfig{Name: t.Name, Description: t.Description, Items: t.Items})
	}
	for _, p := range d.Policies {
		policyNames[p.ID] = p.Name
		if !p.Builtin {
			cfg.Policies = append(cfg.Policies, PolicyConfig{Name: p.Name, Description: p.Description, Document: p.Document})
		}
	}
	for _, a := range d.Attachments {
		ac := AttachmentConfig{Policy: policyNames[a.PolicyID]}
		if a.PrincipalType == PrincipalGroup {
			ac.Group = groupNames[a.PrincipalID]
		} else {
			ac.User = emails[a.PrincipalID]
		}
		cfg.Attachments = append(cfg.Attachments, ac)
	}
	slices.SortFunc(cfg.Attachments, func(a, b AttachmentConfig) int {
		return strings.Compare(a.Policy+a.Group+a.User, b.Policy+b.Group+b.User)
	})
	return cfg, nil
}

// BumpAccessVersion marks access data as changed, e.g. after a user was added to the
// directory and may now match an existing attachment.
func (s *Store) BumpAccessVersion(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `UPDATE instance SET access_version = access_version + 1`)
	return err
}
