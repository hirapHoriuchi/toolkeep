package webauth

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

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

func (s *Service) rootSubmit(w http.ResponseWriter, r *http.Request) {
	email := strings.TrimSpace(r.PostFormValue("email"))
	password := r.PostFormValue("password")
	again := func(status int, key string) {
		s.opts.UI.Render(w, r, status, "login_root", ui.Page{Title: "root.title", Error: key, Data: map[string]string{"Email": email}})
	}

	u, err := s.opts.Store.UserByEmail(r.Context(), email)
	if err != nil || !u.IsRoot {
		_, _ = secret.VerifyPassword(dummyHash, password)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, err)
			return
		}
		again(http.StatusUnauthorized, "err.login")
		return
	}
	cred, err := s.opts.Store.RootCredential(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if cred.LockedUntil != nil && time.Now().Before(*cred.LockedUntil) {
		again(http.StatusTooManyRequests, "err.locked")
		return
	}
	ok, err := secret.VerifyPassword(cred.PasswordHash, password)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.opts.Store.RecordRootLogin(r.Context(), u.ID, ok, rootMaxFailures, rootLockFor); err != nil {
		s.fail(w, r, err)
		return
	}
	if !ok {
		s.opts.Logger.Warn("root sign-in failed: wrong password", "remote", r.RemoteAddr)
		again(http.StatusUnauthorized, "err.login")
		return
	}

	factors, err := s.opts.Store.Factors(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Without any factor (only possible right after setup) root may only enrol one.
	pending := len(factors) > 0
	if err := s.startSession(w, r, u.ID, pending); err != nil {
		s.fail(w, r, err)
		return
	}
	if !pending {
		s.rootSignedIn(r, u)
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
}

func (s *Service) rootSignedIn(r *http.Request, u store.User) {
	s.opts.Logger.Warn("root signed in", "remote", r.RemoteAddr)
	s.notifyRoot(u.Email, "Drawbridge: root signed in",
		fmt.Sprintf("The root account signed in to %s at %s from %s.\n\nIf this was not you, change the root password and review the audit log.\n",
			s.opts.PublicURL, time.Now().UTC().Format(time.RFC1123), r.RemoteAddr))
}

// pendingRoot returns the root user of a session waiting for its second factor.
func (s *Service) pendingRoot(w http.ResponseWriter, r *http.Request) (Signed, bool) {
	cur, ok := s.Current(r)
	if !ok || !cur.Pending || !cur.User.IsRoot {
		http.Redirect(w, r, "/login/root", http.StatusSeeOther)
		return Signed{}, false
	}
	return cur, true
}

type mfaData struct {
	Sent, HasTOTP, HasKey, HasEmail bool
}

func (s *Service) mfaData(r *http.Request, userID string) (mfaData, []store.Factor, error) {
	factors, err := s.opts.Store.Factors(r.Context(), userID)
	var d mfaData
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

func (s *Service) mfaPage(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.pendingRoot(w, r)
	if !ok {
		return
	}
	d, _, err := s.mfaData(r, cur.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d.Sent = r.URL.Query().Get("sent") == "1"
	s.opts.UI.Render(w, r, http.StatusOK, "login_mfa", ui.Page{Title: "mfa.title", Data: d})
}

func (s *Service) mfaSendEmail(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.pendingRoot(w, r)
	if !ok {
		return
	}
	d, _, err := s.mfaData(r, cur.User.ID)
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
	http.Redirect(w, r, "/login/mfa?sent=1", http.StatusSeeOther)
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

func (s *Service) mfaVerify(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.pendingRoot(w, r)
	if !ok {
		return
	}
	d, factors, err := s.mfaData(r, cur.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cred, err := s.opts.Store.RootCredential(r.Context(), cur.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if cred.LockedUntil != nil && time.Now().Before(*cred.LockedUntil) {
		s.opts.UI.Render(w, r, http.StatusTooManyRequests, "login_mfa", ui.Page{Title: "mfa.title", Error: "err.locked", Data: d})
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
	if err := s.opts.Store.RecordRootLogin(r.Context(), cur.User.ID, verified, rootMaxFailures, rootLockFor); err != nil {
		s.fail(w, r, err)
		return
	}
	if !verified {
		s.opts.Logger.Warn("root sign-in failed: wrong second-factor code", "remote", r.RemoteAddr)
		s.opts.UI.Render(w, r, http.StatusUnauthorized, "login_mfa", ui.Page{Title: "mfa.title", Error: "err.code", Data: d})
		return
	}
	s.completeMFA(w, r, cur)
}

// completeMFA swaps the pending session for a full one under a new token.
func (s *Service) completeMFA(w http.ResponseWriter, r *http.Request, cur Signed) {
	token := secret.NewToken()
	if err := s.opts.Store.CompleteMFA(r.Context(), secret.Hash(cur.Token), secret.Hash(token), sessionTTL); err != nil {
		s.fail(w, r, err)
		return
	}
	s.setCookie(w, sessionCookie, token, sessionTTL)
	s.rootSignedIn(r, cur.User)
	if wantsJSON(r) {
		writeJSON(w, map[string]string{"next": "/account"})
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}
