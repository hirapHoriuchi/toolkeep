package access

import (
	"strings"
	"testing"
)

func TestMatch(t *testing.T) {
	tests := []struct {
		pattern, value string
		want           bool
	}{
		{"*", "", true},
		{"*", "anything/at/all", true},
		{"mgw:tool/wiki/get_*", "mgw:tool/wiki/get_page", true},
		{"mgw:tool/wiki/get_*", "mgw:tool/wiki/delete_page", false},
		{"mgw:tool/wiki/*", "mgw:tool/wikis/x", false},
		{"mgw:tool/*/search", "mgw:tool/wiki/search", true},
		{"mgw:tool/*/search", "mgw:tool/wiki/search2", false},
		{"a*b*c", "aXXbYYc", true},
		{"a*b*c", "aXXcYYb", false},
		{"mcp:*", "mcp:CallTool", true},
		{"admin:*", "mcp:CallTool", false},
		{"exact", "exact", true},
		{"exact", "exactly", false},
		{"**", "x", true},
	}
	for _, tt := range tests {
		if got := Match(tt.pattern, tt.value); got != tt.want {
			t.Errorf("Match(%q, %q) = %v", tt.pattern, tt.value, got)
		}
	}
}

func TestMatchIsLinear(t *testing.T) {
	// A naive backtracking matcher takes exponential time on this input.
	pattern := strings.Repeat("a*", 30) + "b"
	value := strings.Repeat("a", 5000)
	if Match(pattern, value) {
		t.Error("unexpected match")
	}
}

func TestValidate(t *testing.T) {
	good := `{"statements":[{"effect":"Allow","actions":["mcp:CallTool"],"resources":["mgw:server/wiki","mgw:toolset/x"]},
		{"effect":"Deny","actions":["mcp:*"],"resources":["mgw:tool/wiki/delete_*"]}]}`
	if _, err := ParseDocument([]byte(good)); err != nil {
		t.Errorf("valid document rejected: %v", err)
	}
	for name, doc := range map[string]string{
		"empty":          `{"statements":[]}`,
		"bad effect":     `{"statements":[{"effect":"allow","actions":["*"],"resources":["*"]}]}`,
		"unknown action": `{"statements":[{"effect":"Allow","actions":["mcp:Delete"],"resources":["*"]}]}`,
		"bad resource":   `{"statements":[{"effect":"Allow","actions":["*"],"resources":["tool/wiki"]}]}`,
		"no resources":   `{"statements":[{"effect":"Allow","actions":["*"],"resources":[]}]}`,
		"unknown field":  `{"statements":[{"effect":"Allow","actions":["*"],"resources":["*"],"condition":{}}]}`,
		"empty server":   `{"statements":[{"effect":"Allow","actions":["*"],"resources":["mgw:server/"]}]}`,
		"not json":       `nope`,
	} {
		if _, err := ParseDocument([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidToolsetItem(t *testing.T) {
	for item, want := range map[string]bool{
		"wiki/*": true, "wiki/get_*": true, "*/search": true, "mgw:skill/report": true,
		"wiki": false, "/x": false, "wiki/": false, "wiki/a b": false, "mgw:skill/": false,
	} {
		if got := ValidToolsetItem(item); got != want {
			t.Errorf("ValidToolsetItem(%q) = %v", item, got)
		}
	}
}
