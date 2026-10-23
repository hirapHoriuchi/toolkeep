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

	"drawbridge/internal/audit"
	"drawbridge/internal/secret"
	"drawbridge/internal/store"
	"drawbridge/internal/ui"
)

// dummyHash is verified when the e-mail is unknown, so a wrong address takes as long as
// a wrong password and does not reveal the root address.
var dummyHash, _ = secret.HashPassword("drawbridge-timing-equaliser")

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

func (s *Service) rootPage(w http.ResponseWriter, r *http.Request) {
	s.opts.UI.Render(w, r, http.StatusOK, "login_root", ui.Page{Title: "root.title", Data: map[string]string{}})
}

func locked(until *time.Time) bool { return until != nil && time.Now().Before(*until) }

func (s *Service) rootSubmit(w http.ResponseWriter, r *http.Request) {
	email := strings.TrimSpace(r.PostFormValue("email"))
	password := r.PostFormValue("password")
	again := func(status int, key string) {
		s.opts.UI.Render(w, r, status, "login_root", ui.Page{Title: "root.title", Error: key, Data: map[string]string{"Email": email}})
	}
	release, ok := s.tryHash()
	if !ok {
		again(http.StatusTooManyRequests, "err.busy")
		return
	}
	defer release()

	u, err := s.opts.Store.UserByEmail(r.Context(), email)
	if err != nil || !u.IsRoot {
		_, _ = secret.VerifyPassword(dummyHash, password)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, err)
			return
		}
		s.record(r, store.User{}, email, "auth.root.password", "", audit.Denied, false)
		again(http.StatusUnauthorized, "err.login")
		return
	}
	cred, err := s.opts.Store.RootCredential(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if locked(cred.LockedUntil) || locked(cred.MFALockedUntil) {
		s.record(r, u, "", "auth.root.password", "locked", audit.Denied, false)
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
		s.opts.Logger.Warn("root sign-in failed: wrong password", "remote", r.RemoteAddr)
		s.record(r, u, "", "auth.root.password", "", audit.Denied, false)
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
		// Only possible before the first factor exists (right after setup or a reset).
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
	http.Redirect(w, r, signInMode.base, http.StatusSeeOther)
}

func (s *Service) rootSignedIn(r *http.Request, u store.User) {
	s.opts.Logger.Warn("root signed in", "remote", r.RemoteAddr)
	s.record(r, u, "", "auth.signin", "root", audit.OK, true)
	s.notifyRoot(u.Email, "Drawbridge: root signed in",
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

// mfaSession returns root's session for a second-factor check in the given mode.
func (s *Service) mfaSession(w http.ResponseWriter, r *http.Request, m mfaMode) (Signed, bool) {
	cur, ok := s.Current(r)
	want := store.SessionPendingMFA
	if m.reauth {
		want = store.SessionAuthenticated
	}
	if !ok || !cur.User.IsRoot || cur.Session.State != want {
		http.Redirect(w, r, "/login/root", http.StatusSeeOther)
		return Signed{}, false
	}
	return cur, true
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
	return s.opts.Mailer.Send(r.Context(), u.Email, "Drawbridge sign-in code: "+code,
		fmt.Sprintf("Your Drawbridge code is %s. It expires in 10 minutes.\n\nIf you did not try to sign in, someone may know the root password.\n", code))
}

func sixDigits() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(1_000_000))
	return fmt.Sprintf("%06d", n.Int64())
}

// mfaLocked reports, and renders, a second-factor lockout.
func (s *Service) mfaLocked(w http.ResponseWriter, r *http.Request, userID string, d mfaData) bool {
	cred, err := s.opts.Store.RootCredential(r.Context(), userID)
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
			s.opts.Logger.Warn("root second-factor check failed: wrong code", "remote", r.RemoteAddr)
			s.record(r, cur.User, "", "auth.root.mfa", "code", audit.Denied, false)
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
		s.rootSignedIn(r, cur.User)
	}
	if wantsJSON(r) {
		writeJSON(w, map[string]string{"next": next})
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}
