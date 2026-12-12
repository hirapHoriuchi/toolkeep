// Package access evaluates IAM-style policies: who may use which tools, and who may
// administer the gateway.
package access

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Actions. Wildcards such as "mcp:*", "admin:*" and "*" are allowed in policies.
const (
	ActionCallTool       = "mcp:CallTool"   // see and call a tool
	ActionUseSkill       = "skill:Use"      // see and fetch an Agent Skill
	ActionAccessUI       = "admin:AccessUI" // open the admin UI at all
	ActionManageServers  = "admin:ManageServers"
	ActionManageToolsets = "admin:ManageToolsets"
	ActionManageUsers    = "admin:ManageUsers"
	ActionManageGroups   = "admin:ManageGroups"
	ActionManagePolicies = "admin:ManagePolicies"
	ActionManageSSO      = "admin:ManageSSO"
	ActionViewAuditLog   = "admin:ViewAuditLog"
	// ActionIssueTokens issues personal access tokens for users. Whoever issues one
	// sees it once, so it lets them act as that user on the MCP endpoint.
	ActionIssueTokens = "admin:IssueTokens"
)

// KnownActions lists every action, for validation and for the admin UI.
var KnownActions = []string{
	ActionCallTool, ActionUseSkill, ActionAccessUI, ActionManageServers, ActionManageToolsets,
	ActionManageUsers, ActionManageGroups, ActionManagePolicies, ActionManageSSO, ActionViewAuditLog,
	ActionIssueTokens,
}

// Resource prefixes.
const (
	resourcePrefix = "mgw:"
	toolPrefix     = "mgw:tool/"
	serverPrefix   = "mgw:server/"
	toolsetPrefix  = "mgw:toolset/"
	skillPrefix    = "mgw:skill/"
	adminResource  = "mgw:admin"
)

// ToolResource names a tool for policy evaluation.
func ToolResource(server, tool string) string { return toolPrefix + server + "/" + tool }

// SkillResource names an Agent Skill.
func SkillResource(name string) string { return skillPrefix + name }

// AdminResource names the administration area.
func AdminResource() string { return adminResource }

// Effects.
const (
	Allow = "Allow"
	Deny  = "Deny"
)

// Statement allows or denies actions on resources.
type Statement struct {
	Effect    string   `json:"effect"`
	Actions   []string `json:"actions"`
	Resources []string `json:"resources"`
}

// Document is the body of a policy.
type Document struct {
	Statements []Statement `json:"statements"`
}

// ParseDocument decodes and validates a policy document.
func ParseDocument(data []byte) (Document, error) {
	var d Document
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, fmt.Errorf("policy document: %w", err)
	}
	return d, d.Validate()
}

// maxStatements bounds a policy's size.
const maxStatements = 100

// Validate checks effects, actions and resource names.
func (d Document) Validate() error {
	if len(d.Statements) == 0 {
		return errors.New("a policy needs at least one statement")
	}
	if len(d.Statements) > maxStatements {
		return fmt.Errorf("a policy may have at most %d statements", maxStatements)
	}
	var errs []error
	for i, s := range d.Statements {
		where := fmt.Sprintf("statement %d", i+1)
		if s.Effect != Allow && s.Effect != Deny {
			errs = append(errs, fmt.Errorf("%s: effect must be %q or %q", where, Allow, Deny))
		}
		if len(s.Actions) == 0 || len(s.Resources) == 0 {
			errs = append(errs, fmt.Errorf("%s: actions and resources must not be empty", where))
		}
		for _, a := range s.Actions {
			if !validAction(a) {
				errs = append(errs, fmt.Errorf("%s: unknown action %q", where, a))
			}
		}
		for _, r := range s.Resources {
			if !validResource(r) {
				errs = append(errs, fmt.Errorf("%s: invalid resource %q (use mgw:tool/SERVER/TOOL, mgw:server/SERVER, mgw:toolset/NAME, mgw:skill/NAME, mgw:admin or *)", where, r))
			}
		}
	}
	return errors.Join(errs...)
}

func validAction(a string) bool {
	if a == "*" {
		return true
	}
	for _, k := range KnownActions {
		if Match(a, k) {
			return true // exact, or a wildcard that matches at least one real action
		}
	}
	return false
}

func validResource(r string) bool {
	if r == "*" || r == adminResource {
		return true
	}
	for _, p := range []string{toolPrefix, serverPrefix, toolsetPrefix, skillPrefix} {
		if strings.HasPrefix(r, p) && len(r) > len(p) {
			return true
		}
	}
	return false
}

// MentionsAdmin reports whether a policy document allows or denies any admin:* action,
// directly or through a wildcard. Only root may create, change, attach or detach such
// policies, or change who holds them, so partial administrators cannot raise anyone's
// administrative rights, including their own.
func MentionsAdmin(raw []byte) bool {
	d, err := ParseDocument(raw)
	if err != nil {
		return true // be conservative about documents that do not parse
	}
	for _, st := range d.Statements {
		for _, a := range st.Actions {
			for _, k := range KnownActions {
				if strings.HasPrefix(k, "admin:") && Match(a, k) {
					return true
				}
			}
		}
	}
	return false
}

// ValidToolsetItem reports whether a tool set item is a SERVER/TOOL pattern or a skill.
func ValidToolsetItem(item string) bool {
	if strings.HasPrefix(item, skillPrefix) {
		return len(item) > len(skillPrefix)
	}
	server, tool, ok := strings.Cut(item, "/")
	return ok && server != "" && tool != "" && !strings.ContainsAny(item, " \t\n")
}

// Match reports whether value matches pattern, where "*" in pattern matches any run of
// characters (including none and including "/"). It runs in linear time: on a mismatch
// it backtracks only to the most recent star.
func Match(pattern, value string) bool {
	p, v := 0, 0
	star, mark := -1, 0
	for v < len(value) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, v
			p++
		case p < len(pattern) && pattern[p] == value[v]:
			p++
			v++
		case star >= 0:
			p = star + 1
			mark++
			v = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
