package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakeCheck struct{ err error }

func (f fakeCheck) Check(context.Context) error { return f.err }

func TestEndpoints(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	down := errors.New("down")

	tests := []struct {
		name       string
		path       string
		checks     map[string]Checker
		wantStatus int
		wantBody   map[string]string
	}{
		{
			name:       "healthz ignores dependencies",
			path:       "/healthz",
			checks:     map[string]Checker{"database": fakeCheck{down}},
			wantStatus: http.StatusOK,
			wantBody:   map[string]string{"status": "ok", "version": "test"},
		},
		{
			name:       "readyz all ok",
			path:       "/readyz",
			checks:     map[string]Checker{"database": fakeCheck{}, "cache": fakeCheck{}},
			wantStatus: http.StatusOK,
			wantBody:   map[string]string{"database": "ok", "cache": "ok"},
		},
		{
			name:       "readyz one dependency down",
			path:       "/readyz",
			checks:     map[string]Checker{"database": fakeCheck{}, "cache": fakeCheck{down}},
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   map[string]string{"database": "ok", "cache": "unavailable"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			Health(mux, logger, "test", tt.checks)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tt.path, nil))

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			var got map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			for k, v := range tt.wantBody {
				if got[k] != v {
					t.Errorf("body[%q] = %q, want %q", k, got[k], v)
				}
			}
		})
	}
}

func TestReadyzRejectsPost(t *testing.T) {
	mux := http.NewServeMux()
	Health(mux, slog.New(slog.NewTextHandler(io.Discard, nil)), "test", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/readyz", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
}

func TestCrossOriginBlocksForeignPosts(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	h := CrossOrigin(ok, "POST /oauth/token")

	post := func(path, site string) int {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set("Sec-Fetch-Site", site)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := post("/login/password", "cross-site"); code != http.StatusForbidden {
		t.Errorf("cross-site form post: %d, want 403", code)
	}
	if code := post("/login/password", "same-origin"); code != http.StatusOK {
		t.Errorf("same-origin post: %d", code)
	}
	if code := post("/oauth/token", "cross-site"); code != http.StatusOK {
		t.Errorf("bypassed endpoint: %d", code)
	}
}
