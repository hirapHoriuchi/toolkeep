// Package webauth handles browser sign-in: first-run setup, password sign-in with a
// second factor (root, and users an administrator invited), single sign-on through
// identity providers, password links, and the account security page.
package webauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/notify"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/ui"
)

// Session lifetimes and limits.
const (
	sessionTTL      = 12 * time.Hour
	pendingTTL      = 10 * time.Minute // between password and second factor
	enrollmentTTL   = time.Hour        // a password user registering a first second factor
	flowCookieTTL   = 10 * time.Minute // SSO and WebAuthn ceremonies
	emailCodeTTL    = 10 * time.Minute
	maxCodeAttempts = 5
	// reauthWindow is how recently a password user must have passed a second factor to
	// add or remove one.
	reauthWindow = 10 * time.Minute
	// maxPasswordHashing bounds concurrent Argon2id work from unauthenticated requests.
	maxPasswordHashing = 4
)

// Lockouts of password users, counted separately for the password and the second factor.
var (
	passwordLockout = store.Lockout{Max: 5, For: 15 * time.Minute}
	mfaLockout      = store.Lockout{Max: 5, For: 15 * time.Minute}
)

const (
	sessionCookie  = "toolkeep_session"
	ssoCookie      = "toolkeep_sso"
	webauthnCookie = "toolkeep_webauthn"
)

// Options configures the Service.
type Options struct {
	Store     *store.Store
	Box       *secret.Box
	Mailer    notify.Mailer
	UI        *ui.Renderer
	PublicURL *url.URL
	Logger    *slog.Logger
	// HTTPClient reaches identity providers; it should honour the outbound proxy.
	HTTPClient *http.Client
	// Audit records sign-ins and changes to second factors; nil records nothing.
	Audit *audit.Recorder
}

// Service serves the sign-in and account pages.
type Service struct {
	opts     Options
	secure   bool               // cookies get the Secure flag when the public URL is HTTPS
	webauthn *webauthn.WebAuthn // nil when security keys cannot work on the public URL
	hashing  chan struct{}      // semaphore for password hashing
	mailing  chan struct{}      // semaphore for reset requests handled in the background

	oidcMu    sync.Mutex
	oidcCache map[string]*oidcClient // provider ID -> discovered configuration

	isAdmin func(store.User) bool // shows the admin UI link; nil hides it
}

// SetAdminCheck tells the account page who may open the admin UI.
func (s *Service) SetAdminCheck(f func(store.User) bool) { s.isAdmin = f }

// New creates the Service.
func New(opts Options) (*Service, error) {
	if opts.HTTPClient == nil {
		opts.HTTPClient = http.DefaultClient
	}
	if opts.Mailer == nil {
		opts.Mailer = notify.Disabled{}
	}
	// Browsers allow security keys only on a host name served over HTTPS (or localhost).
	var wa *webauthn.WebAuthn
	host := opts.PublicURL.Hostname()
	if _, err := netip.ParseAddr(host); err != nil && (opts.PublicURL.Scheme == "https" || host == "localhost") {
		origin := opts.PublicURL.Scheme + "://" + opts.PublicURL.Host
		if wa, err = webauthn.New(&webauthn.Config{RPID: host, RPDisplayName: "Toolkeep", RPOrigins: []string{origin}}); err != nil {
			return nil, fmt.Errorf("webauthn: %w", err)
		}
	} else {
		opts.Logger.Warn("security keys (FIDO2) are unavailable: the public URL must use HTTPS and a host name, not an IP address")
	}
	return &Service{
		opts:      opts,
		secure:    opts.PublicURL.Scheme == "https",
		webauthn:  wa,
		hashing:   make(chan struct{}, maxPasswordHashing),
		mailing:   make(chan struct{}, maxBackgroundMail),
		oidcCache: map[string]*oidcClient{},
	}, nil
}

// Routes registers the pages on mux.
func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /setup", s.setupPage)
	mux.HandleFunc("POST /setup", s.setupSubmit)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("GET /login/password", s.passwordPage)
	mux.HandleFunc("POST /login/password", s.passwordSubmit)
	mux.HandleFunc("GET /login/root", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login/password", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /password/forgot", s.forgotPage)
	mux.HandleFunc("POST /password/forgot", s.forgotSubmit)
	mux.HandleFunc("GET /password/set", s.setPage)
	mux.HandleFunc("POST /password/set", s.setSubmit)
	mux.HandleFunc("POST /login/sso/{id}", s.ssoStart)
	mux.HandleFunc("GET /login/sso/callback", s.ssoCallback)
	mux.HandleFunc("POST /logout", s.logout)
	// The second-factor check serves two purposes: finishing password sign-in, and
	// re-confirming before a password user changes their second factors.
	for _, m := range []mfaMode{signInMode, reauthMode} {
		mux.HandleFunc("GET "+m.base, s.mfaPage(m))
		mux.HandleFunc("POST "+m.base+"/email", s.mfaSendEmail(m))
		mux.HandleFunc("POST "+m.base+"/verify", s.mfaVerify(m))
		mux.HandleFunc("POST "+m.base+"/webauthn/begin", s.mfaWebAuthnBegin(m))
		mux.HandleFunc("POST "+m.base+"/webauthn/finish", s.mfaWebAuthnFinish(m))
	}
	mux.HandleFunc("GET /account", s.accountPage)
	mux.HandleFunc("POST /account/factors/email", s.enrollEmailStart)
	mux.HandleFunc("POST /account/factors/email/confirm", s.enrollEmailConfirm)
	mux.HandleFunc("GET /account/factors/totp", s.enrollTOTPPage)
	mux.HandleFunc("POST /account/factors/totp", s.enrollTOTPSubmit)
	mux.HandleFunc("GET /account/factors/webauthn", s.enrollKeyPage)
	mux.HandleFunc("POST /account/factors/webauthn/begin", s.enrollKeyBegin)
	mux.HandleFunc("POST /account/factors/webauthn/finish", s.enrollKeyFinish)
	mux.HandleFunc("POST /account/factors/{id}/delete", s.deleteFactor)
}

func (s *Service) home(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// Signed is a signed-in browser.
type Signed struct {
	User    store.User
	Token   string
	Session store.WebSession
}

// recentlyVerified reports whether the session passed a second factor within reauthWindow.
func (c Signed) recentlyVerified() bool {
	return c.Session.MFAVerifiedAt != nil && time.Since(*c.Session.MFAVerifiedAt) < reauthWindow
}

// Current returns the browser's session, if any.
func (s *Service) Current(r *http.Request) (Signed, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return Signed{}, false
	}
	sess, err := s.opts.Store.Session(r.Context(), secret.Hash(c.Value))
	if err != nil {
		return Signed{}, false
	}
	u, err := s.opts.Store.UserByID(r.Context(), sess.UserID)
	if err != nil || !u.Active() {
		return Signed{}, false
	}
	return Signed{User: u, Token: c.Value, Session: sess}, true
}

// RequireUser returns the fully signed-in user, or redirects and returns false. An
// enrollment session (a password user without a second factor) is sent to the account
// page.
func (s *Service) RequireUser(w http.ResponseWriter, r *http.Request) (store.User, bool) {
	cur, ok := s.Current(r)
	if !ok {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return store.User{}, false
	}
	switch cur.Session.State {
	case store.SessionAuthenticated:
		return cur.User, true
	case store.SessionPendingMFA:
		http.Redirect(w, r, signInMode.base, http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	}
	return store.User{}, false
}

// signedIn returns an authenticated or enrollment session, for the account pages.
func (s *Service) signedIn(w http.ResponseWriter, r *http.Request) (Signed, bool) {
	cur, ok := s.Current(r)
	if !ok {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return Signed{}, false
	}
	if cur.Session.State == store.SessionPendingMFA {
		http.Redirect(w, r, signInMode.base, http.StatusSeeOther)
		return Signed{}, false
	}
	return cur, true
}

func (s *Service) startSession(w http.ResponseWriter, r *http.Request, userID, state string) error {
	token := secret.NewToken()
	ttl := sessionTTL
	switch state {
	case store.SessionPendingMFA:
		ttl = pendingTTL
	case store.SessionEnrollment:
		ttl = enrollmentTTL
	}
	if err := s.opts.Store.CreateSession(r.Context(), secret.Hash(token), userID, state, ttl); err != nil {
		return err
	}
	s.setCookie(w, sessionCookie, token, ttl)
	return nil
}

func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = s.opts.Store.DeleteSession(r.Context(), secret.Hash(c.Value))
	}
	s.clearCookie(w, sessionCookie)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Service) setCookie(w http.ResponseWriter, name, value string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: int(ttl.Seconds()),
		HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Service) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode})
}

// sealed cookies carry short-lived SSO state encrypted with the gateway key, so any
// replica can finish a sign-in another one started.
type sealedEnvelope struct {
	Exp  int64           `json:"exp"`
	Data json.RawMessage `json:"data"`
}

func (s *Service) setSealed(w http.ResponseWriter, name string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	env, _ := json.Marshal(sealedEnvelope{Exp: time.Now().Add(flowCookieTTL).Unix(), Data: data})
	s.setCookie(w, name, base64.RawURLEncoding.EncodeToString(s.opts.Box.Seal(env, []byte(name))), flowCookieTTL)
	return nil
}

var errFlowExpired = errors.New("ceremony state missing or expired")

func (s *Service) takeSealed(w http.ResponseWriter, r *http.Request, name string, v any) error {
	c, err := r.Cookie(name)
	s.clearCookie(w, name)
	if err != nil {
		return errFlowExpired
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return errFlowExpired
	}
	plain, err := s.opts.Box.Open(raw, []byte(name))
	if err != nil {
		return errFlowExpired
	}
	var env sealedEnvelope
	if err := json.Unmarshal(plain, &env); err != nil || time.Now().Unix() > env.Exp {
		return errFlowExpired
	}
	return json.Unmarshal(env.Data, v)
}

// safeNext keeps post-login redirects on this site. Browsers strip tabs and newlines
// from URLs, so "/\t/evil.example" would become "//evil.example"; such characters and
// backslashes are rejected outright, and the result must have no scheme or host.
func safeNext(next string) string {
	const fallback = "/account"
	if !strings.HasPrefix(next, "/") || strings.ContainsRune(next, '\\') {
		return fallback
	}
	for _, r := range next {
		if r < 0x20 || r == 0x7f {
			return fallback
		}
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || strings.HasPrefix(next, "//") {
		return fallback
	}
	return next
}

// tryHash reserves a slot for Argon2id work, or reports that the server is busy.
func (s *Service) tryHash() (release func(), ok bool) {
	select {
	case s.hashing <- struct{}{}:
		return func() { <-s.hashing }, true
	default:
		return nil, false
	}
}

func (s *Service) fail(w http.ResponseWriter, r *http.Request, err error) {
	s.opts.Logger.Error("request failed", "path", r.URL.Path, "err", err)
	s.opts.UI.Error(w, r, http.StatusInternalServerError, "err.generic")
}

// notifyUser e-mails a user about a security event on their account, without delaying
// the request.
func (s *Service) notifyUser(to, subject, body string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := s.opts.Mailer.Send(ctx, to, subject, body); err != nil {
			s.opts.Logger.Warn("could not send security notice", "err", err)
		}
	}()
}

// record adds a sign-in or account event to the audit log.
func (s *Service) record(r *http.Request, u store.User, email, action, target, outcome string, notify bool) {
	if email == "" {
		email = u.Email
	}
	s.opts.Audit.Record(audit.Event{
		ActorID: u.ID, ActorEmail: email, Action: action, Target: target, Outcome: outcome,
		Remote: audit.RemoteAddr(r), Notify: notify,
	})
}
