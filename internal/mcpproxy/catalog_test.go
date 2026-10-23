package mcpproxy

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func objTool(name string) *mcp.Tool {
	return &mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}}
}

func TestBuildCatalog(t *testing.T) {
	c := BuildCatalog(map[string][]*mcp.Tool{
		"alpha": {objTool("search"), objTool("get-page")},
		"beta":  {objTool("search")},
	}, discard)

	if len(c) != 3 {
		t.Fatalf("got %d entries: %v", len(c), c)
	}
	e, ok := c["alpha__search"]
	if !ok || e.Server != "alpha" || e.Original != "search" || e.Tool.Name != "alpha__search" {
		t.Errorf("alpha__search = %+v", e)
	}
	if _, ok := c["beta__search"]; !ok {
		t.Error("same tool name on two servers must not collide")
	}
}

func TestBuildCatalogSkipsInvalid(t *testing.T) {
	c := BuildCatalog(map[string][]*mcp.Tool{
		"alpha": {
			objTool("ok"),
			objTool("has space"),
			objTool(strings.Repeat("x", 130)),
			{Name: "no-schema"},
			{Name: "array-schema", InputSchema: map[string]any{"type": "array"}},
			{Name: "string-schema", InputSchema: "not an object"},
			nil,
		},
	}, discard)

	if len(c) != 1 {
		t.Errorf("want only alpha__ok, got %v", keys(c))
	}
}

func TestFingerprintTracksDefinition(t *testing.T) {
	a := BuildCatalog(map[string][]*mcp.Tool{"s": {objTool("t")}}, discard)
	b := BuildCatalog(map[string][]*mcp.Tool{"s": {objTool("t")}}, discard)
	changed := objTool("t")
	changed.Description = "new"
	c := BuildCatalog(map[string][]*mcp.Tool{"s": {changed}}, discard)

	if a["s__t"].Fingerprint != b["s__t"].Fingerprint {
		t.Error("identical tools must have equal fingerprints")
	}
	if a["s__t"].Fingerprint == c["s__t"].Fingerprint {
		t.Error("changed description must change the fingerprint")
	}
}

func TestBuildCatalogDoesNotMutateInput(t *testing.T) {
	orig := objTool("t")
	BuildCatalog(map[string][]*mcp.Tool{"s": {orig}}, discard)
	if orig.Name != "t" {
		t.Errorf("input tool renamed to %q", orig.Name)
	}
}

func keys(c Catalog) []string {
	var out []string
	for k := range c {
		out = append(out, k)
	}
	return out
}
