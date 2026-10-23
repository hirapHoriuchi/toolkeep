package connections

import (
	"slices"
	"testing"
)

func TestWellKnown(t *testing.T) {
	tests := map[string][]string{
		"https://mcp.example.com/mcp":  {"https://mcp.example.com/.well-known/x/mcp", "https://mcp.example.com/.well-known/x"},
		"https://auth.example.com":     {"https://auth.example.com/.well-known/x"},
		"https://auth.example.com/":    {"https://auth.example.com/.well-known/x"},
		"https://auth.example.com/t/1": {"https://auth.example.com/.well-known/x/t/1", "https://auth.example.com/.well-known/x"},
	}
	for in, want := range tests {
		if got := wellKnown(in, "x"); !slices.Equal(got, want) {
			t.Errorf("wellKnown(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestAllowedURL(t *testing.T) {
	if !allowedURL("https://a.example/x", false) || allowedURL("http://a.example/x", false) {
		t.Error("https must be required for https upstreams")
	}
	if !allowedURL("http://a.example/x", true) {
		t.Error("http must be allowed when the administrator configured an http upstream")
	}
	if allowedURL("ftp://a.example", true) || allowedURL("/relative", true) {
		t.Error("non-http schemes and relative URLs must be refused")
	}
}
