package ui

import (
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestEveryPageRenders(t *testing.T) {
	r, err := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	data := map[string]any{
		"Email": "root@example.com", "Next": "/", "Message": "setup.done", "Providers": []map[string]string{{"ID": "p1", "Name": "Google"}},
		"Sent": true, "HasTOTP": true, "HasKey": true, "HasEmail": true, "Root": true, "Password": true,
		"Token": "t", "Purpose": "invite",
		"Factors": []map[string]any{{"ID": "f1", "Label": "Phone", "LastUsed": ""}},
		"QR":      "data:image/png;base64,AA==", "Secret": "ABC", "Enrollment": "e", "Label": "Phone",
		"Client": "Claude <Code>", "RedirectHost": "localhost", "Params": map[string]string{"client_id": "c"},
	}
	for _, name := range slices.Sorted(maps.Keys(r.pages)) {
		for _, lang := range []string{"en", "ja"} {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Accept-Language", lang)
			rec := httptest.NewRecorder()
			r.Render(rec, req, http.StatusOK, name, Page{Title: "login.title", Error: "err.code", Data: data})
			if rec.Code != http.StatusOK {
				t.Errorf("%s/%s: status %d: %s", name, lang, rec.Code, rec.Body)
			}
		}
	}
}

func TestEscapesUntrustedText(t *testing.T) {
	r, _ := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	rec := httptest.NewRecorder()
	r.Render(rec, httptest.NewRequest(http.MethodGet, "/", nil), http.StatusOK, "consent", Page{
		Title: "consent.title",
		Data:  map[string]any{"Client": "<script>alert(1)</script>", "RedirectHost": "x", "Params": map[string]string{}},
	})
	if strings.Contains(rec.Body.String(), "<script>alert(1)") {
		t.Error("client name rendered unescaped")
	}
	if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("security headers missing")
	}
}

func TestLang(t *testing.T) {
	cases := map[string]string{"": "en", "ja-JP,ja;q=0.9": "ja", "en-US,ja;q=0.5": "en", "fr,ja;q=0.8": "ja", "fr": "en"}
	for header, want := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept-Language", header)
		if got := Lang(req); got != want {
			t.Errorf("Lang(%q) = %q, want %q", header, got, want)
		}
	}
}

// TestTemplatesUseKnownKeys catches typos and keys that were never added: an unknown
// key would be shown to users verbatim.
func TestTemplatesUseKnownKeys(t *testing.T) {
	key := regexp.MustCompile(`t (?:\.|\$\.)Lang "([a-z.]+)"`)
	entries, _ := files.ReadDir("templates")
	for _, e := range entries {
		data, _ := files.ReadFile("templates/" + e.Name())
		for _, m := range key.FindAllStringSubmatch(string(data), -1) {
			if _, ok := messages["en"][m[1]]; !ok {
				t.Errorf("%s uses unknown key %q", e.Name(), m[1])
			}
		}
	}
}

func TestEveryKeyHasEnglish(t *testing.T) {
	for key := range messages["ja"] {
		if _, ok := messages["en"][key]; !ok {
			t.Errorf("key %q has no English text", key)
		}
	}
}
