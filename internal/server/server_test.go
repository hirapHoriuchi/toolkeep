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
			srv := New(":0", logger, "test", tt.checks, nil)
			rec := httptest.NewRecorder()
			srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tt.path, nil))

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
	srv := New(":0", slog.New(slog.NewTextHandler(io.Discard, nil)), "test", nil, nil)
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/readyz", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
}
