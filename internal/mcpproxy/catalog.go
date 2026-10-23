// Package mcpproxy serves the gateway's MCP endpoint and forwards tool calls upstream.
package mcpproxy

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Separator joins a server name and a tool name, e.g. "notion__search".
const Separator = "__"

// maxToolName is the longest tool name MCP allows.
const maxToolName = 128

// Entry is one tool as exposed by the gateway.
type Entry struct {
	Server   string    // upstream server name
	Original string    // tool name on the upstream
	Tool     *mcp.Tool // tool definition with the namespaced name
	// Fingerprint changes whenever the exposed definition changes.
	Fingerprint [sha256.Size]byte
}

// Catalog maps namespaced tool names to entries.
type Catalog map[string]Entry

// BuildCatalog namespaces every upstream tool. Tools whose namespaced name or input
// schema MCP would reject are skipped with a warning instead of breaking the gateway.
func BuildCatalog(tools map[string][]*mcp.Tool, logger *slog.Logger) Catalog {
	c := make(Catalog)
	for _, server := range slices.Sorted(maps.Keys(tools)) {
		for _, t := range tools[server] {
			if t == nil {
				continue
			}
			e, err := newEntry(server, t)
			if err != nil {
				logger.Warn("skipping upstream tool", "upstream", server, "tool", t.Name, "err", err)
				continue
			}
			if _, dup := c[e.Tool.Name]; dup {
				logger.Warn("skipping duplicate upstream tool", "upstream", server, "tool", t.Name)
				continue
			}
			c[e.Tool.Name] = e
		}
	}
	return c
}

func newEntry(server string, t *mcp.Tool) (Entry, error) {
	name := server + Separator + t.Name
	if err := validName(name); err != nil {
		return Entry{}, err
	}
	if err := objectSchema(t.InputSchema); err != nil {
		return Entry{}, err
	}
	exposed := *t
	exposed.Name = name
	data, err := json.Marshal(&exposed)
	if err != nil {
		return Entry{}, fmt.Errorf("encoding tool: %w", err)
	}
	return Entry{Server: server, Original: t.Name, Tool: &exposed, Fingerprint: sha256.Sum256(data)}, nil
}

func validName(name string) error {
	if len(name) > maxToolName {
		return fmt.Errorf("namespaced name %q exceeds %d characters", name, maxToolName)
	}
	for _, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.'
		if !ok {
			return fmt.Errorf("name %q contains invalid character %q", name, r)
		}
	}
	return nil
}

// objectSchema checks the rule mcp.Server.AddTool enforces (it panics otherwise).
func objectSchema(schema any) error {
	if schema == nil {
		return errors.New("missing input schema")
	}
	data, err := json.Marshal(schema)
	if err != nil {
		return fmt.Errorf("encoding input schema: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return errors.New("input schema is not a JSON object")
	}
	if m["type"] != "object" {
		return fmt.Errorf(`input schema type is %v, want "object"`, m["type"])
	}
	return nil
}
