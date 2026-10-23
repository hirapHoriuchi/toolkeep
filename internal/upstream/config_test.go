package upstream

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "upstreams.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadFile(t *testing.T) {
	t.Setenv("TEST_UPSTREAM_TOKEN", "dummy-token")
	path := writeFile(t, `{"servers":[
		{"name":"alpha","url":"http://alpha.test/mcp","timeout":"5s","headers":{"X-Team":"dev"},
		 "secretHeaders":{"Authorization":"TEST_UPSTREAM_TOKEN"}},
		{"name":"beta","url":"https://beta.test/mcp"}
	]}`)

	servers, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 {
		t.Fatalf("got %d servers", len(servers))
	}
	if got := servers[0].timeout(); got != 5*time.Second {
		t.Errorf("alpha timeout = %v", got)
	}
	if got := servers[1].timeout(); got != DefaultTimeout {
		t.Errorf("beta timeout = %v, want default", got)
	}
	h := servers[0].header()
	if h.Get("Authorization") != "dummy-token" || h.Get("X-Team") != "dev" {
		t.Errorf("headers = %v", h)
	}
}

func TestValidateRejects(t *testing.T) {
	tests := map[string]struct {
		servers []ServerConfig
		want    string
	}{
		"bad name":        {[]ServerConfig{{Name: "Has_Underscore", URL: "http://a.test"}}, "name must match"},
		"duplicate":       {[]ServerConfig{{Name: "a", URL: "http://a.test"}, {Name: "a", URL: "http://a.test"}}, "duplicate"},
		"relative url":    {[]ServerConfig{{Name: "a", URL: "/mcp"}}, "absolute http(s)"},
		"bad scheme":      {[]ServerConfig{{Name: "a", URL: "ftp://a.test"}}, "absolute http(s)"},
		"negative":        {[]ServerConfig{{Name: "a", URL: "http://a.test", Timeout: -1}}, "positive"},
		"missing secret":  {[]ServerConfig{{Name: "a", URL: "http://a.test", SecretHeaders: map[string]string{"Authorization": "TEST_UNSET_VAR"}}}, "TEST_UNSET_VAR"},
		"name too long":   {[]ServerConfig{{Name: strings.Repeat("a", 33), URL: "http://a.test"}}, "name must match"},
		"leading hyphen":  {[]ServerConfig{{Name: "-a", URL: "http://a.test"}}, "name must match"},
		"empty name":      {[]ServerConfig{{Name: "", URL: "http://a.test"}}, "name must match"},
		"uppercase":       {[]ServerConfig{{Name: "Alpha", URL: "http://a.test"}}, "name must match"},
		"host-less https": {[]ServerConfig{{Name: "a", URL: "https://"}}, "absolute http(s)"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			err := Validate(tt.servers)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Validate() = %v, want error containing %q", err, tt.want)
			}
		})
	}
}

func TestLoadFileRejectsBadDuration(t *testing.T) {
	path := writeFile(t, `{"servers":[{"name":"a","url":"http://a.test","timeout":30}]}`)
	if _, err := LoadFile(path); err == nil {
		t.Error("expected error for numeric timeout")
	}
}

func TestValidateAuth(t *testing.T) {
	t.Setenv("TEST_CLIENT_SECRET", "dummy-secret")
	good := []AuthConfig{
		{},
		{Type: AuthOAuthUser},
		{Type: AuthOAuthUser, ClientID: "id", ClientSecretEnv: "TEST_CLIENT_SECRET", Scopes: []string{"read"}},
		{Type: AuthOAuthClient, ClientID: "id", ClientSecretEnv: "TEST_CLIENT_SECRET"},
		{Type: AuthUserHeaders, Fields: []HeaderField{{Header: "X-Api-Key", Secret: true}}},
	}
	for _, a := range good {
		if err := Validate([]ServerConfig{{Name: "a", URL: "https://a.test", Auth: a}}); err != nil {
			t.Errorf("%+v rejected: %v", a, err)
		}
	}
	bad := map[string]AuthConfig{
		"unknown type":      {Type: "magic"},
		"client no secret":  {Type: AuthOAuthClient, ClientID: "id"},
		"headers no fields": {Type: AuthUserHeaders},
		"reserved header":   {Type: AuthUserHeaders, Fields: []HeaderField{{Header: "Host"}}},
		"invalid header":    {Type: AuthUserHeaders, Fields: []HeaderField{{Header: "Bad Header"}}},
		"unset secret env":  {Type: AuthOAuthUser, ClientSecretEnv: "TEST_UNSET_SECRET"},
		"bad issuer":        {Type: AuthOAuthUser, AuthorizationServer: "ftp://x"},
	}
	for name, a := range bad {
		if err := Validate([]ServerConfig{{Name: "a", URL: "https://a.test", Auth: a}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
