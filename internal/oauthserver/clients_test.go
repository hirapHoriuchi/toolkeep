package oauthserver

import (
	"net/netip"
	"testing"
)

func TestValidRedirect(t *testing.T) {
	ok := []string{
		"https://claude.ai/api/mcp/auth_callback",
		"http://localhost:33418/callback",
		"http://127.0.0.1/cb",
		"http://[::1]:8080/cb",
		"cursor://anysphere.cursor-retrieval/oauth/callback",
	}
	bad := []string{
		"http://example.com/cb",           // plain http off loopback
		"https://example.com/cb#fragment", // fragments are forbidden
		"javascript:alert(1)",
		"data:text/html,hi",
		"/relative",
		"https://",
	}
	for _, u := range ok {
		if err := validRedirect(u); err != nil {
			t.Errorf("validRedirect(%q) = %v", u, err)
		}
	}
	for _, u := range bad {
		if err := validRedirect(u); err == nil {
			t.Errorf("validRedirect(%q) accepted", u)
		}
	}
}

func TestRedirectMatches(t *testing.T) {
	tests := []struct {
		registered, requested string
		want                  bool
	}{
		{"https://app.example.com/cb", "https://app.example.com/cb", true},
		{"https://app.example.com/cb", "https://app.example.com/cb2", false},
		{"https://app.example.com/cb", "https://evil.example.com/cb", false},
		{"http://127.0.0.1:5000/cb", "http://127.0.0.1:61234/cb", true}, // any loopback port
		{"http://127.0.0.1/cb", "http://127.0.0.1:61234/other", false},
		{"http://127.0.0.1/cb", "http://localhost:61234/cb", false},
		{"https://app.example.com:443/cb", "https://app.example.com:8443/cb", false}, // ports matter off loopback
	}
	for _, tt := range tests {
		if got := redirectMatches(tt.registered, tt.requested); got != tt.want {
			t.Errorf("redirectMatches(%q, %q) = %v", tt.registered, tt.requested, got)
		}
	}
}

func TestIsCIMD(t *testing.T) {
	for id, want := range map[string]bool{
		"https://claude.ai/oauth/client-metadata.json": true,
		"https://example.com":                          false, // needs a path
		"http://example.com/client.json":               false,
		"https://user@example.com/client.json":         false,
		"dcr_abc":                                      false,
	} {
		if got := isCIMD(id); got != want {
			t.Errorf("isCIMD(%q) = %v", id, got)
		}
	}
}

func TestPublicIP(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8":         true,
		"2001:4860::8888": true,
		"10.0.0.1":        false,
		"172.16.0.1":      false,
		"192.168.1.1":     false,
		"127.0.0.1":       false,
		"169.254.169.254": false, // cloud metadata service
		"100.64.0.1":      false,
		"::1":             false,
		"fd00::1":         false,
		"fe80::1":         false,
		"::ffff:10.0.0.1": false,
		"0.0.0.0":         false,
	} {
		if got := publicIP(netip.MustParseAddr(addr)); got != want {
			t.Errorf("publicIP(%s) = %v", addr, got)
		}
	}
}

func TestClientMetadataValidation(t *testing.T) {
	good := clientMetadata{RedirectURIs: []string{"http://127.0.0.1/cb"}}
	if err := good.validate(); err != nil {
		t.Error(err)
	}
	for name, m := range map[string]clientMetadata{
		"no redirect": {},
		"secret":      {RedirectURIs: []string{"http://127.0.0.1/cb"}, TokenEndpointAuthMethod: "client_secret_basic"},
		"bad uri":     {RedirectURIs: []string{"http://example.com/cb"}},
	} {
		if err := m.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter(2, 3600e9)
	if !l.allow("a") || !l.allow("a") || l.allow("a") {
		t.Error("limit of 2 not enforced")
	}
	if !l.allow("b") {
		t.Error("keys must be limited independently")
	}
}
