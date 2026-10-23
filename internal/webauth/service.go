// Package webauth handles browser sign-in: first-run setup, root sign-in with a second
// factor, single sign-on through identity providers, and the account security page.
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

	"drawbridge/internal/notify"
	"drawbridge/internal/secret"
	"drawbridge/internal/store"
	"drawbridge/internal/ui"
)

// Session lifetimes.
const (
	sessionTTL      = 12 * time.Hour
	pendingTTL      = 10 * time.Minute // between root password and second factor
	flowCookieTTL   = 10 * time.Minute // SSO and WebAuthn ceremonies
	emailCodeTTL    = 10 * time.Minute
	maxCodeAttempts = 5
	// Root lockout: after rootMaxFailures wrong passwords or codes, wait rootLockFor.
	rootMaxFailures = 5
	rootLockFor     = 15 * time.Minute
)

const (
	sessionCookie  = "drawbridge_session"
	ssoCookie      = "drawbridge_sso"
	webauthnCookie = "drawbridge_webauthn"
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
}

// Service serves the sign-in and account pages.
type Service struct {
	opts     Options
	secure   bool // cookies get the Secure flag when the public URL is HTTPS
	webauthn *webauthn.WebAuthn

	oidcMu    sync.Mutex
	oidcCache map[string]*oidcClient // provider ID -> discovered configuration
}

// New creates the Service.
func New(opts Options) (*Service, error) {
	// Browsers allow security keys only on a host name served over HTTPS (or localhost).
	var wa *webauthn.WebAuthn
	host := opts.PublicURL.Hostname()
	if _, err := netip.ParseAddr(host); err != nil && (opts.PublicURL.Scheme == "https" || host == "localhost") {
		origin := opts.PublicURL.Scheme + "://" + opts.PublicURL.Host
		var err error
		wa, err = webauthn.New(&webauthn.Config{RPID: host, RPDisplayName: "Drawbridge", RPOrigins: []string{origin}})
		if err != nil {
			return nil, fmt.Errorf("webauthn: %w", err)
		}
	} else {
		opts.Logger.Warn("security keys (FIDO2) are unavailable: the public URL must use HTTPS and a host name, not an IP address")
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = http.DefaultClient
	}
	if opts.Mailer == nil {
		opts.Mailer = notify.Disabled{}
	}
	return &Service{
		opts:      opts,
		secure:    opts.PublicURL.Scheme == "https",
		webauthn:  wa,
		oidcCache: map[string]*oidcClient{},
	}, nil
}

// Routes registers the pages on mux.
func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /setup", s.setupPage)
	mux.HandleFunc("POST /setup", s.setupSubmit)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("GET /login/root", s.rootPage)
	mux.HandleFunc("POST /login/root", s.rootSubmit)
	mux.HandleFunc("GET /login/mfa", s.mfaPage)
	mux.HandleFunc("POST /login/mfa/email", s.mfaSendEmail)
	mux.HandleFunc("POST /login/mfa/verify", s.mfaVerify)
	mux.HandleFunc("POST /login/mfa/webauthn/begin", s.mfaWebAuthnBegin)
	mux.HandleFunc("POST /login/mfa/webauthn/finish", s.mfaWebAuthnFinish)
	mux.HandleFunc("POST /login/sso/{id}", s.ssoStart)
	mux.HandleFunc("GET /login/sso/callback", s.ssoCallback)
	mux.HandleFunc("POST /logout", s.logout)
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
	Pending bool // root passed the password but not the second factor yet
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
	return Signed{User: u, Token: c.Value, Pending: sess.MFAPending}, true
}

// RequireUser returns the fully signed-in user, or redirects to sign-in and returns false.
// Root without any second factor may only reach the account page to register one.
func (s *Service) RequireUser(w http.ResponseWriter, r *http.Request) (store.User, bool) {
	cur, ok := s.Current(r)
	if !ok {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return store.User{}, false
	}
	if cur.Pending {
		http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
		return store.User{}, false
	}
	if cur.User.IsRoot && r.URL.Path != "/account" && !strings.HasPrefix(r.URL.Path, "/account/factors") {
		factors, err := s.opts.Store.Factors(r.Context(), cur.User.ID)
		if err != nil {
			s.fail(w, r, err)
			return store.User{}, false
		}
		if len(factors) == 0 {
			http.Redirect(w, r, "/account", http.StatusSeeOther)
			return store.User{}, false
		}
	}
	return cur.User, true
}

func (s *Service) startSession(w http.ResponseWriter, r *http.Request, userID string, pending bool) error {
	token := secret.NewToken()
	ttl := sessionTTL
	if pending {
		ttl = pendingTTL
	}
	if err := s.opts.Store.CreateSession(r.Context(), secret.Hash(token), userID, pending, ttl); err != nil {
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

// sealed cookies carry short-lived ceremony state (SSO, WebAuthn) encrypted with the
// gateway key, so any replica can finish a ceremony another one started.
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

// safeNext keeps post-login redirects on this site.
func safeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") {
		return "/account"
	}
	return next
}

func (s *Service) fail(w http.ResponseWriter, r *http.Request, err error) {
	s.opts.Logger.Error("request failed", "path", r.URL.Path, "err", err)
	s.opts.UI.Error(w, r, http.StatusInternalServerError, "err.generic")
}

// notifyRoot e-mails the root mailbox about a security event, without delaying the request.
func (s *Service) notifyRoot(to, subject, body string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := s.opts.Mailer.Send(ctx, to, subject, body); err != nil {
			s.opts.Logger.Warn("could not send security notice", "err", err)
		}
	}()
}
