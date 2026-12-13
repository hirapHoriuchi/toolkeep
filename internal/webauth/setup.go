package webauth

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"strings"

	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/ui"
)

// EnsureSetupToken prints a fresh one-time setup token to the log while no root user
// exists. Only someone who can read the server log can therefore create root, even if
// others on the network reach the setup page first. Each start replaces the token.
func (s *Service) EnsureSetupToken(ctx context.Context) error {
	exists, err := s.opts.Store.RootExists(ctx)
	if err != nil || exists {
		return err
	}
	token := secret.NewToken()
	if err := s.opts.Store.SetSetupToken(ctx, secret.Hash(token)); err != nil {
		return err
	}
	s.opts.Logger.Warn("setup required: open the setup page and enter this one-time token",
		"url", s.opts.PublicURL.String()+"/setup", "setup_token", token)
	return nil
}

type setupData struct{ Email string }

func (s *Service) setupPage(w http.ResponseWriter, r *http.Request) {
	if exists, err := s.opts.Store.RootExists(r.Context()); err != nil {
		s.fail(w, r, err)
		return
	} else if exists {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.opts.UI.Render(w, r, http.StatusOK, "setup", ui.Page{Title: "setup.title", Data: setupData{}})
}

func (s *Service) setupSubmit(w http.ResponseWriter, r *http.Request) {
	email := strings.TrimSpace(r.PostFormValue("email"))
	password := r.PostFormValue("password")
	tokenHash := secret.Hash(r.PostFormValue("token"))
	again := func(status int, key string) {
		s.opts.UI.Render(w, r, status, "setup", ui.Page{Title: "setup.title", Error: key, Data: setupData{Email: email}})
	}
	// Check the token before any expensive hashing, so the page cannot be used to burn CPU.
	if ok, err := s.opts.Store.SetupTokenMatches(r.Context(), tokenHash); err != nil {
		s.fail(w, r, err)
		return
	} else if !ok {
		again(http.StatusForbidden, "err.token")
		return
	}
	if _, err := mail.ParseAddress(email); err != nil {
		again(http.StatusBadRequest, "err.email")
		return
	}
	if password != r.PostFormValue("password2") {
		again(http.StatusBadRequest, "err.mismatch")
		return
	}
	release, ok := s.tryHash()
	if !ok {
		again(http.StatusTooManyRequests, "err.busy")
		return
	}
	hash, err := secret.HashPassword(password)
	release()
	if errors.Is(err, secret.ErrWeakPassword) {
		again(http.StatusBadRequest, "err.weak")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}

	root, err := s.opts.Store.CreateRoot(r.Context(), tokenHash, email, hash)
	switch {
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrSetupDone):
		again(http.StatusForbidden, "err.token")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.opts.Logger.Info("root user created", "email", root.Email)
	s.record(r, root, "", "auth.setup", "root", audit.OK, true)
	// The new session may only register a second factor until one exists.
	if err := s.startSession(w, r, root.ID, store.SessionEnrollment); err != nil {
		s.fail(w, r, err)
		return
	}
	s.opts.UI.Render(w, r, http.StatusOK, "message", ui.Page{
		Title: "setup.title",
		Data:  map[string]string{"Message": "setup.done", "Next": "/account"},
	})
}
