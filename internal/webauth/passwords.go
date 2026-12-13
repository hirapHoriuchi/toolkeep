package webauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/ui"
)

// Password links: lifetimes and limits.
const (
	inviteTTL = 72 * time.Hour
	resetTTL  = time.Hour
	// resetInterval is the least time between two reset links requested from the sign-in
	// page for the same user, so the page cannot be used to flood a mailbox.
	resetInterval = 5 * time.Minute
	// maxBackgroundMail bounds reset requests being handled at once; more are dropped.
	maxBackgroundMail = 8
)

// Reasons SendPasswordLink refuses a user.
var (
	ErrRootPassword = errors.New("the root password can only be reset from the server shell")
	ErrUserDisabled = errors.New("the user is disabled")
)

// SendPasswordLink e-mails a user a one-time link to choose a password: an invitation if
// they have none yet, otherwise a reset. Administrators trigger it. The link goes only to
// the user's own address and is never shown to the administrator, who could otherwise
// take over the account together with the upstream credentials its owner connected.
func (s *Service) SendPasswordLink(ctx context.Context, u store.User) (purpose string, err error) {
	if u.IsRoot {
		return "", ErrRootPassword
	}
	if !u.Active() {
		return "", ErrUserDisabled
	}
	purpose = store.PasswordInvite
	switch _, err := s.opts.Store.PasswordCredential(ctx, u.ID); {
	case err == nil:
		purpose = store.PasswordReset
	case !errors.Is(err, store.ErrNotFound):
		return "", err
	}
	return purpose, s.mailPasswordLink(ctx, u, purpose, 0)
}

// mailPasswordLink issues a link and e-mails it. A link that could not be sent is
// discarded again, so it does not show as a pending invitation.
func (s *Service) mailPasswordLink(ctx context.Context, u store.User, purpose string, minInterval time.Duration) error {
	token := secret.NewToken()
	ttl := resetTTL
	if purpose == store.PasswordInvite {
		ttl = inviteTTL
	}
	if err := s.opts.Store.IssuePasswordToken(ctx, u.ID, purpose, secret.Hash(token), ttl, minInterval); err != nil {
		return err
	}
	link := s.opts.PublicURL.String() + "/password/set?token=" + url.QueryEscape(token)
	subject := "Toolkeep: reset your password"
	body := fmt.Sprintf("Someone asked to reset the password of your Toolkeep account (%s) at %s.\n\n"+
		"Choose a new password here. The link works once and expires in 1 hour:\n%s\n\n"+
		"If this was not you, ignore this e-mail; your password stays as it is.\n", u.Email, s.opts.PublicURL, link)
	if purpose == store.PasswordInvite {
		subject = "Toolkeep: you have been invited"
		body = fmt.Sprintf("An administrator registered you (%s) on Toolkeep at %s.\n\n"+
			"Choose a password here. The link works once and expires in 72 hours:\n%s\n\n"+
			"You will then register a second factor, such as an authenticator app.\n\n"+
			"If you did not expect this, ignore this e-mail.\n", u.Email, s.opts.PublicURL, link)
	}
	if err := s.opts.Mailer.Send(ctx, u.Email, subject, body); err != nil {
		if derr := s.opts.Store.DiscardPasswordToken(context.WithoutCancel(ctx), u.ID, secret.Hash(token)); derr != nil {
			s.opts.Logger.Warn("could not discard an unsent password link", "err", derr)
		}
		return err
	}
	return nil
}

func (s *Service) forgotPage(w http.ResponseWriter, r *http.Request) {
	s.opts.UI.Render(w, r, http.StatusOK, "password_forgot", ui.Page{Title: "forgot.title", Data: passwordData{}})
}

// forgotSubmit sends a reset link to a user who already has a password. The answer is
// the same whether or not the address belongs to anyone, and the work happens in the
// background, so neither the page nor its timing reveals who has an account. Users
// without a password (single sign-on, or an invitation not yet accepted) and root get
// nothing: a password is only ever created through an administrator's invitation.
func (s *Service) forgotSubmit(w http.ResponseWriter, r *http.Request) {
	email := strings.TrimSpace(r.PostFormValue("email"))
	if _, err := mail.ParseAddress(email); err == nil {
		remote := audit.RemoteAddr(r)
		select {
		case s.mailing <- struct{}{}:
			go func() {
				defer func() { <-s.mailing }()
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				s.sendReset(ctx, email, remote)
			}()
		default:
			s.opts.Logger.Warn("dropped a password reset request: too many at once")
		}
	}
	s.opts.UI.Render(w, r, http.StatusOK, "message", ui.Page{
		Title: "forgot.title",
		Data:  map[string]string{"Message": "forgot.sent", "Next": "/login/password"},
	})
}

func (s *Service) sendReset(ctx context.Context, email, remote string) {
	u, err := s.opts.Store.UserByEmail(ctx, email)
	if err != nil || !u.Active() || u.IsRoot {
		return
	}
	if _, err := s.opts.Store.PasswordCredential(ctx, u.ID); err != nil {
		return
	}
	switch err := s.mailPasswordLink(ctx, u, store.PasswordReset, resetInterval); {
	case errors.Is(err, store.ErrTooSoon):
	case err != nil:
		s.opts.Logger.Warn("could not send a password reset link", "user", u.ID, "err", err)
	default:
		s.opts.Audit.Record(audit.Event{
			ActorID: u.ID, ActorEmail: u.Email, Action: "auth.password.forgot", Outcome: audit.OK, Remote: remote,
		})
	}
}

type setData struct{ Token, Email, Purpose string }

// setPage shows the form behind a password link. Opening it changes nothing, so mail
// scanners that follow links cannot use the link up.
func (s *Service) setPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	l, err := s.opts.Store.PasswordLinkFor(r.Context(), secret.Hash(token))
	if errors.Is(err, store.ErrNotFound) {
		s.opts.UI.Error(w, r, http.StatusNotFound, "err.link")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.opts.UI.Render(w, r, http.StatusOK, "password_set", ui.Page{
		Title: "set." + l.Purpose, Data: setData{Token: token, Email: l.User.Email, Purpose: l.Purpose},
	})
}

func (s *Service) setSubmit(w http.ResponseWriter, r *http.Request) {
	token := r.PostFormValue("token")
	password := r.PostFormValue("password")
	tokenHash := secret.Hash(token)
	// Check the link before any expensive hashing, so the page cannot be used to burn CPU.
	l, err := s.opts.Store.PasswordLinkFor(r.Context(), tokenHash)
	if errors.Is(err, store.ErrNotFound) {
		s.opts.UI.Error(w, r, http.StatusNotFound, "err.link")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	again := func(status int, key string) {
		s.opts.UI.Render(w, r, status, "password_set", ui.Page{
			Title: "set." + l.Purpose, Error: key, Data: setData{Token: token, Email: l.User.Email, Purpose: l.Purpose},
		})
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
	// Consuming the link and setting the password happen together; of two submissions
	// of the same link only one succeeds.
	l, err = s.opts.Store.SetPasswordWithToken(r.Context(), tokenHash, hash)
	if errors.Is(err, store.ErrNotFound) {
		s.opts.UI.Error(w, r, http.StatusNotFound, "err.link")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.opts.Logger.Info("user chose a password", "user", l.User.ID, "purpose", l.Purpose)
	s.record(r, l.User, "", "auth.password.set", l.Purpose, audit.OK, false)
	if l.Purpose == store.PasswordReset {
		s.notifyUser(l.User.Email, "Toolkeep: your password was changed",
			fmt.Sprintf("The password of your Toolkeep account at %s was changed at %s.\n\nIf this was not you, tell an administrator at once.\n",
				s.opts.PublicURL, time.Now().UTC().Format(time.RFC1123)))
	}

	factors, err := s.opts.Store.Factors(r.Context(), l.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(factors) == 0 {
		// A new user: the session may only register a second factor until one exists.
		if err := s.startSession(w, r, l.User.ID, store.SessionEnrollment); err != nil {
			s.fail(w, r, err)
			return
		}
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	// Signing in still needs the password and a second factor.
	s.opts.UI.Render(w, r, http.StatusOK, "message", ui.Page{
		Title: "set." + l.Purpose,
		Data:  map[string]string{"Message": "set.done", "Next": "/login/password"},
	})
}
