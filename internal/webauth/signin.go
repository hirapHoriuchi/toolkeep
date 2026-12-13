package webauth

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/ui"
)

// dummyHash is verified when the e-mail is unknown or has no password, so a wrong address
// takes as long as a wrong password and does not reveal who has an account.
var dummyHash, _ = secret.HashPassword("toolkeep-timing-equaliser")

func (s *Service) loginPage(w http.ResponseWriter, r *http.Request) {
	if exists, err := s.opts.Store.RootExists(r.Context()); err != nil {
		s.fail(w, r, err)
		return
	} else if !exists {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	providers, err := s.opts.Store.Providers(r.Context(), true)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.opts.UI.Render(w, r, http.StatusOK, "login", ui.Page{
		Title: "login.title",
		Data:  map[string]any{"Providers": providers, "Next": safeNext(r.URL.Query().Get("next"))},
	})
}

type passwordData struct{ Email, Next string }

func (s *Service) passwordPage(w http.ResponseWriter, r *http.Request) {
	s.opts.UI.Render(w, r, http.StatusOK, "login_password", ui.Page{
		Title: "pw.title", Data: passwordData{Next: safeNext(r.URL.Query().Get("next"))},
	})
}

func locked(until *time.Time) bool { return until != nil && time.Now().Before(*until) }

// passwordSubmit is the first step of password sign-in, for root and for invited users
// who chose a password. A second factor always follows.
func (s *Service) passwordSubmit(w http.ResponseWriter, r *http.Request) {
	email := strings.TrimSpace(r.PostFormValue("email"))
	password := r.PostFormValue("password")
	next := safeNext(r.PostFormValue("next"))
	again := func(status int, key string) {
		s.opts.UI.Render(w, r, status, "login_password", ui.Page{Title: "pw.title", Error: key, Data: passwordData{Email: email, Next: next}})
	}
	release, ok := s.tryHash()
	if !ok {
		again(http.StatusTooManyRequests, "err.busy")
		return
	}
	defer release()

	// Unknown addresses, users without a password and disabled users all get the same
	// answer after the same amount of work.
	u, err := s.opts.Store.UserByEmail(r.Context(), email)
	var cred store.PasswordCredential
	if err == nil && u.Active() {
		cred, err = s.opts.Store.PasswordCredential(r.Context(), u.ID)
	} else if err == nil {
		err = store.ErrNotFound
	}
	if err != nil {
		_, _ = secret.VerifyPassword(dummyHash, password)
		if !errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, err)
			return
		}
		s.record(r, store.User{}, email, "auth.password", "", audit.Denied, false)
		again(http.StatusUnauthorized, "err.login")
		return
	}
	if locked(cred.LockedUntil) || locked(cred.MFALockedUntil) {
		s.record(r, u, "", "auth.password", "locked", audit.Denied, false)
		again(http.StatusTooManyRequests, "err.locked")
		return
	}
	ok, err = secret.VerifyPassword(cred.PasswordHash, password)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !ok {
		if err := s.opts.Store.RecordPasswordFailure(r.Context(), u.ID, passwordLockout); err != nil {
			s.fail(w, r, err)
			return
		}
		s.opts.Logger.Warn("password sign-in failed: wrong password", "user", u.ID, "remote", r.RemoteAddr)
		s.record(r, u, "", "auth.password", "", audit.Denied, false)
		again(http.StatusUnauthorized, "err.login")
		return
	}
	// Only the password counter is cleared; the second-factor counter survives until a
	// sign-in completes, so re-entering the password cannot buy more code guesses.
	if err := s.opts.Store.ResetPasswordFailures(r.Context(), u.ID); err != nil {
		s.fail(w, r, err)
		return
	}

	factors, err := s.opts.Store.Factors(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(factors) == 0 {
		// Only possible before the first factor exists: right after setup, after choosing
		// a first password, or after a root reset that removed the factors.
		if err := s.startSession(w, r, u.ID, store.SessionEnrollment); err != nil {
			s.fail(w, r, err)
			return
		}
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	if err := s.startSession(w, r, u.ID, store.SessionPendingMFA); err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, signInMode.base+"?next="+url.QueryEscape(next), http.StatusSeeOther)
}

// passwordSignedIn records a completed password sign-in. Root's sign-ins are also mailed
// to the root mailbox.
func (s *Service) passwordSignedIn(r *http.Request, u store.User) {
	if !u.IsRoot {
		s.opts.Logger.Info("user signed in", "user", u.ID, "provider", "password")
		s.record(r, u, "", "auth.signin", "password", audit.OK, false)
		return
	}
	s.opts.Logger.Warn("root signed in", "remote", r.RemoteAddr)
	s.record(r, u, "", "auth.signin", "root", audit.OK, true)
	s.notifyUser(u.Email, "Toolkeep: root signed in",
		fmt.Sprintf("The root account signed in to %s at %s from %s.\n\nIf this was not you, reset the root password from the server shell and review the audit log.\n",
			s.opts.PublicURL, time.Now().UTC().Format(time.RFC1123), r.RemoteAddr))
}

// mfaMode is one use of the second-factor check.
type mfaMode struct {
	base   string // URL prefix of the check's pages
	reauth bool   // re-confirming on an authenticated session rather than signing in
}

var (
	signInMode = mfaMode{base: "/login/mfa"}
	reauthMode = mfaMode{base: "/account/reauth", reauth: true}
)

// mfaSession returns the session of a password user for a second-factor check in the
// given mode. Users who sign in through an identity provider have no second factors here.
func (s *Service) mfaSession(w http.ResponseWriter, r *http.Request, m mfaMode) (Signed, bool) {
	cur, ok := s.Current(r)
	want := store.SessionPendingMFA
	if m.reauth {
		want = store.SessionAuthenticated
	}
	if ok && cur.Session.State == want {
		has, err := s.hasPassword(r, cur.User)
		if err != nil {
			s.fail(w, r, err)
			return Signed{}, false
		}
		if has {
			return cur, true
		}
	}
	http.Redirect(w, r, "/login/password", http.StatusSeeOther)
	return Signed{}, false
}

// hasPassword reports whether the user signs in with a password and second factors.
func (s *Service) hasPassword(r *http.Request, u store.User) (bool, error) {
	_, err := s.opts.Store.PasswordCredential(r.Context(), u.ID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

type mfaData struct {
	Base                            string
	Next                            string
	Sent, HasTOTP, HasKey, HasEmail bool
}

func (s *Service) mfaData(r *http.Request, m mfaMode, userID string) (mfaData, []store.Factor, error) {
	factors, err := s.opts.Store.Factors(r.Context(), userID)
	d := mfaData{Base: m.base, Next: safeNext(r.FormValue("next"))}
	for _, f := range factors {
		switch f.Kind {
		case store.FactorTOTP:
			d.HasTOTP = true
		case store.FactorWebAuthn:
			d.HasKey = s.webauthn != nil
		case store.FactorEmailOTP:
			d.HasEmail = true
		}
	}
	return d, factors, err
}

func (s *Service) mfaPage(m mfaMode) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cur, ok := s.mfaSession(w, r, m)
		if !ok {
			return
		}
		d, _, err := s.mfaData(r, m, cur.User.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		d.Sent = r.URL.Query().Get("sent") == "1"
		s.opts.UI.Render(w, r, http.StatusOK, "login_mfa", ui.Page{Title: "mfa.title", Data: d})
	}
}

func (s *Service) mfaSendEmail(m mfaMode) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cur, ok := s.mfaSession(w, r, m)
		if !ok {
			return
		}
		d, _, err := s.mfaData(r, m, cur.User.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if !d.HasEmail {
			s.opts.UI.Error(w, r, http.StatusBadRequest, "err.notfound")
			return
		}
		if err := s.sendCode(r, cur.User); err != nil {
			s.opts.Logger.Error("sending e-mail code failed", "err", err)
			s.opts.UI.Render(w, r, http.StatusBadGateway, "login_mfa", ui.Page{Title: "mfa.title", Error: "err.mail", Data: d})
			return
		}
		http.Redirect(w, r, m.base+"?sent=1&next="+url.QueryEscape(d.Next), http.StatusSeeOther)
	}
}

// sendCode e-mails a fresh 6-digit code to the user.
func (s *Service) sendCode(r *http.Request, u store.User) error {
	code := sixDigits()
	if err := s.opts.Store.SetEmailOTP(r.Context(), u.ID, secretHash(u.ID, code), emailCodeTTL); err != nil {
		return err
	}
	return s.opts.Mailer.Send(r.Context(), u.Email, "Toolkeep sign-in code: "+code,
		fmt.Sprintf("Your Toolkeep code is %s. It expires in 10 minutes.\n\nIf you did not try to sign in, someone may know your password.\n", code))
}

func sixDigits() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(1_000_000))
	return fmt.Sprintf("%06d", n.Int64())
}

// mfaLocked reports, and renders, a second-factor lockout.
func (s *Service) mfaLocked(w http.ResponseWriter, r *http.Request, userID string, d mfaData) bool {
	cred, err := s.opts.Store.PasswordCredential(r.Context(), userID)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	if locked(cred.MFALockedUntil) {
		s.opts.UI.Render(w, r, http.StatusTooManyRequests, "login_mfa", ui.Page{Title: "mfa.title", Error: "err.locked", Data: d})
		return true
	}
	return false
}

func (s *Service) mfaVerify(m mfaMode) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cur, ok := s.mfaSession(w, r, m)
		if !ok {
			return
		}
		d, factors, err := s.mfaData(r, m, cur.User.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if s.mfaLocked(w, r, cur.User.ID, d) {
			return
		}
		code := strings.TrimSpace(r.PostFormValue("code"))
		verified := false
		if len(code) == 6 {
			for _, f := range factors {
				if f.Kind != store.FactorTOTP {
					continue
				}
				if verified, err = s.checkTOTP(r, f, code); err != nil {
					s.fail(w, r, err)
					return
				} else if verified {
					break
				}
			}
			if !verified && d.HasEmail {
				if verified, err = s.opts.Store.CheckEmailOTP(r.Context(), cur.User.ID, secretHash(cur.User.ID, code), maxCodeAttempts); err != nil {
					s.fail(w, r, err)
					return
				}
				if verified {
					for _, f := range factors {
						if f.Kind == store.FactorEmailOTP {
							_ = s.opts.Store.TouchFactor(r.Context(), f.ID)
						}
					}
				}
			}
		}
		if !verified {
			if err := s.opts.Store.RecordMFAFailure(r.Context(), cur.User.ID, mfaLockout); err != nil {
				s.fail(w, r, err)
				return
			}
			s.opts.Logger.Warn("second-factor check failed: wrong code", "user", cur.User.ID, "remote", r.RemoteAddr)
			s.record(r, cur.User, "", "auth.mfa", "code", audit.Denied, false)
			s.opts.UI.Render(w, r, http.StatusUnauthorized, "login_mfa", ui.Page{Title: "mfa.title", Error: "err.code", Data: d})
			return
		}
		s.passMFA(w, r, m, cur, d.Next)
	}
}

// passMFA finishes a successful second-factor check.
func (s *Service) passMFA(w http.ResponseWriter, r *http.Request, m mfaMode, cur Signed, next string) {
	if err := s.opts.Store.ResetAllFailures(r.Context(), cur.User.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	if m.reauth {
		if err := s.opts.Store.MarkMFAVerified(r.Context(), secret.Hash(cur.Token)); err != nil {
			s.fail(w, r, err)
			return
		}
	} else {
		// Swap the pending session for a full one under a new token.
		token := secret.NewToken()
		if err := s.opts.Store.CompleteMFA(r.Context(), secret.Hash(cur.Token), secret.Hash(token), sessionTTL); err != nil {
			s.fail(w, r, err)
			return
		}
		s.setCookie(w, sessionCookie, token, sessionTTL)
		s.passwordSignedIn(r, cur.User)
	}
	if wantsJSON(r) {
		writeJSON(w, map[string]string{"next": next})
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}
