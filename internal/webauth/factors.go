package webauth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"image/png"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"
	"github.com/pquerna/otp/totp"

	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/ui"
)

// TOTP parameters: 30-second steps, one step of clock skew either way.
const (
	totpPeriod = 30
	totpSkew   = 1
	qrSize     = 240
	maxLabel   = 64
)

// WebAuthn ceremony purposes.
const (
	purposeRegister = "webauthn_register"
	purposeLogin    = "webauthn_login"
)

type factorView struct {
	ID, Label, LastUsed string
}

func (s *Service) accountPage(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.signedIn(w, r)
	if !ok {
		return
	}
	u := cur.User
	password, err := s.hasPassword(r, u)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	data := map[string]any{
		"Email": u.Email, "Root": u.IsRoot, "Password": password, "KeysAvailable": s.webauthn != nil,
		"Admin": cur.Session.State == store.SessionAuthenticated && s.isAdmin != nil && s.isAdmin(u),
	}
	if password {
		factors, err := s.opts.Store.Factors(r.Context(), u.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		var views []factorView
		hasEmail := false
		for _, f := range factors {
			v := factorView{ID: f.ID, Label: f.Label}
			if f.LastUsedAt != nil {
				v.LastUsed = f.LastUsedAt.Local().Format("2006-01-02 15:04")
			}
			views = append(views, v)
			hasEmail = hasEmail || f.Kind == store.FactorEmailOTP
		}
		data["Factors"] = views
		data["HasEmail"] = hasEmail
	}
	s.opts.UI.Render(w, r, http.StatusOK, "account", ui.Page{Title: "acct.title", Data: data})
}

// factorSession returns a password user's session if it may change second factors now.
// An enrollment session may add the first factor. An authenticated session must have
// passed a second factor within reauthWindow; otherwise it is sent to re-confirm, so a
// stolen session cannot quietly replace the user's factors. Users who sign in through an
// identity provider have no factors here.
func (s *Service) factorSession(w http.ResponseWriter, r *http.Request) (Signed, bool) {
	cur, ok := s.signedIn(w, r)
	if !ok {
		return Signed{}, false
	}
	if has, err := s.hasPassword(r, cur.User); err != nil {
		s.fail(w, r, err)
		return Signed{}, false
	} else if !has {
		s.opts.UI.Error(w, r, http.StatusForbidden, "err.notfound")
		return Signed{}, false
	}
	if cur.Session.State == store.SessionEnrollment || cur.recentlyVerified() {
		return cur, true
	}
	if wantsJSON(r) {
		http.Error(w, "re-confirm your second factor first", http.StatusForbidden)
		return Signed{}, false
	}
	next := "/account"
	if r.Method == http.MethodGet {
		next = r.URL.Path
	}
	http.Redirect(w, r, reauthMode.base+"?next="+url.QueryEscape(next), http.StatusSeeOther)
	return Signed{}, false
}

// factorAdded finishes adding a factor. The first factor upgrades an enrollment session
// to an authenticated one under a new token and ends every other enrollment session.
func (s *Service) factorAdded(w http.ResponseWriter, r *http.Request, cur Signed, kind string) bool {
	s.opts.Logger.Warn("second factor added", "user", cur.User.ID, "kind", kind)
	s.record(r, cur.User, "", "auth.factor.add", kind, audit.OK, cur.User.IsRoot)
	if cur.Session.State != store.SessionEnrollment {
		return true
	}
	token := secret.NewToken()
	if err := s.opts.Store.CompleteEnrollment(r.Context(), secret.Hash(cur.Token), secret.Hash(token), sessionTTL); err != nil {
		s.fail(w, r, err)
		return false
	}
	s.setCookie(w, sessionCookie, token, sessionTTL)
	if err := s.opts.Store.ResetAllFailures(r.Context(), cur.User.ID); err != nil {
		s.fail(w, r, err)
		return false
	}
	return true
}

func (s *Service) deleteFactor(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.factorSession(w, r)
	if !ok {
		return
	}
	switch err := s.opts.Store.DeleteFactor(r.Context(), cur.User.ID, r.PathValue("id")); {
	case errors.Is(err, store.ErrLastFactor):
		s.opts.UI.Error(w, r, http.StatusConflict, "err.last")
	case errors.Is(err, store.ErrNotFound):
		s.opts.UI.Error(w, r, http.StatusNotFound, "err.notfound")
	case err != nil:
		s.fail(w, r, err)
	default:
		s.opts.Logger.Warn("second factor removed", "user", cur.User.ID, "factor", r.PathValue("id"))
		s.record(r, cur.User, "", "auth.factor.remove", r.PathValue("id"), audit.OK, cur.User.IsRoot)
		if cur.User.IsRoot {
			s.notifyUser(cur.User.Email, "Toolkeep: a root second factor was removed",
				"A second factor was removed from the root account. If this was not you, reset root from the server shell.\n")
		} else {
			s.notifyUser(cur.User.Email, "Toolkeep: a second factor was removed",
				"A second factor was removed from your Toolkeep account. If this was not you, tell an administrator at once.\n")
		}
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	}
}

// --- e-mail codes ---

// enrollEmailStart proves the mailbox works before relying on it for sign-in.
func (s *Service) enrollEmailStart(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.factorSession(w, r)
	if !ok {
		return
	}
	if err := s.sendCode(r, cur.User); err != nil {
		s.opts.Logger.Error("sending e-mail code failed", "err", err)
		s.opts.UI.Error(w, r, http.StatusBadGateway, "err.mail")
		return
	}
	s.opts.UI.Render(w, r, http.StatusOK, "enroll_email", ui.Page{Title: "acct.add", Data: map[string]string{"Email": cur.User.Email}})
}

func (s *Service) enrollEmailConfirm(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.factorSession(w, r)
	if !ok {
		return
	}
	u := cur.User
	code := strings.TrimSpace(r.PostFormValue("code"))
	verified, err := s.opts.Store.CheckEmailOTP(r.Context(), u.ID, secretHash(u.ID, code), maxCodeAttempts)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !verified {
		s.opts.UI.Render(w, r, http.StatusUnauthorized, "enroll_email", ui.Page{Title: "acct.add", Error: "err.code", Data: map[string]string{"Email": u.Email}})
		return
	}
	if _, err := s.opts.Store.AddFactor(r.Context(), u.ID, store.FactorEmailOTP, "E-mail: "+u.Email, nil, nil); errors.Is(err, store.ErrConflict) {
		s.opts.UI.Error(w, r, http.StatusConflict, "err.exists")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if s.factorAdded(w, r, cur, store.FactorEmailOTP) {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	}
}

// --- TOTP ---

// totpState is the per-factor TOTP state kept in the credential column.
type totpState struct {
	LastCounter uint64 `json:"last_counter"`
}

type totpEnrollment struct {
	UserID string `json:"user_id"`
	Secret string `json:"secret"`
	Exp    int64  `json:"exp"`
}

func (s *Service) enrollTOTPPage(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.factorSession(w, r)
	if !ok {
		return
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "Toolkeep (" + s.opts.PublicURL.Host + ")", AccountName: cur.User.Email})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.renderTOTP(w, r, http.StatusOK, "", cur.User, key.Secret(), "Authenticator app")
}

func (s *Service) renderTOTP(w http.ResponseWriter, r *http.Request, status int, errKey string, u store.User, secretB32, label string) {
	key, err := otp.NewKeyFromURL("otpauth://totp/" + url.PathEscape("Toolkeep:"+u.Email) +
		"?secret=" + secretB32 + "&issuer=Toolkeep&period=30&digits=6&algorithm=SHA1")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	img, err := key.Image(qrSize, qrSize)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		s.fail(w, r, err)
		return
	}
	enrollment, _ := json.Marshal(totpEnrollment{UserID: u.ID, Secret: secretB32, Exp: time.Now().Add(flowCookieTTL).Unix()})
	s.opts.UI.Render(w, r, status, "enroll_totp", ui.Page{Title: "totp.title", Error: errKey, Data: map[string]any{
		// The PNG is generated here, so it is safe to mark as a trusted URL; html/template
		// would otherwise replace the data: URL with a placeholder.
		"QR":         template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())),
		"Secret":     secretB32,
		"Label":      label,
		"Enrollment": base64.RawURLEncoding.EncodeToString(s.opts.Box.Seal(enrollment, []byte("totp-enrollment"))),
	}})
}

func (s *Service) enrollTOTPSubmit(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.factorSession(w, r)
	if !ok {
		return
	}
	u := cur.User
	var e totpEnrollment
	raw, err := base64.RawURLEncoding.DecodeString(r.PostFormValue("enrollment"))
	if err == nil {
		var plain []byte
		if plain, err = s.opts.Box.Open(raw, []byte("totp-enrollment")); err == nil {
			err = json.Unmarshal(plain, &e)
		}
	}
	if err != nil || e.UserID != u.ID || time.Now().Unix() > e.Exp {
		s.opts.UI.Error(w, r, http.StatusBadRequest, "err.code")
		return
	}
	label := clampLabel(r.PostFormValue("label"), "Authenticator app")
	counter, ok := matchTOTP(e.Secret, strings.TrimSpace(r.PostFormValue("code")), time.Now(), 0)
	if !ok {
		s.renderTOTP(w, r, http.StatusUnauthorized, "err.code", u, e.Secret, label)
		return
	}
	state, _ := json.Marshal(totpState{LastCounter: counter})
	_, err = s.opts.Store.AddFactor(r.Context(), u.ID, store.FactorTOTP, label,
		func(id string) []byte { return s.opts.Box.Seal([]byte(e.Secret), []byte("factor:"+id)) }, state)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if s.factorAdded(w, r, cur, store.FactorTOTP) {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	}
}

// checkTOTP verifies a code against a stored factor. The step is recorded atomically, so
// a code is accepted at most once even when submitted twice at the same moment.
func (s *Service) checkTOTP(r *http.Request, f store.Factor, code string) (bool, error) {
	seed, err := s.opts.Box.Open(f.Secret, []byte("factor:"+f.ID))
	if err != nil {
		return false, err
	}
	var st totpState
	if len(f.Credential) > 0 {
		_ = json.Unmarshal(f.Credential, &st)
	}
	counter, ok := matchTOTP(string(seed), code, time.Now(), st.LastCounter)
	if !ok {
		return false, nil
	}
	state, _ := json.Marshal(totpState{LastCounter: counter})
	return s.opts.Store.AdvanceTOTP(r.Context(), f.ID, counter, state)
}

// matchTOTP returns the time step a code belongs to, accepting only steps after notBefore.
func matchTOTP(secretB32, code string, now time.Time, notBefore uint64) (uint64, bool) {
	if len(code) != 6 {
		return 0, false
	}
	current := uint64(now.Unix()) / totpPeriod
	for d := -totpSkew; d <= totpSkew; d++ {
		counter := uint64(int64(current) + int64(d))
		if counter <= notBefore {
			continue
		}
		want, err := hotp.GenerateCodeCustom(secretB32, counter, hotp.ValidateOpts{Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if err == nil && constantEqual(want, code) {
			return counter, true
		}
	}
	return 0, false
}

// --- WebAuthn ---

type waUser struct {
	u       store.User
	factors []store.Factor
}

func (w waUser) WebAuthnID() []byte          { return []byte(w.u.ID) }
func (w waUser) WebAuthnName() string        { return w.u.Email }
func (w waUser) WebAuthnDisplayName() string { return w.u.Email }
func (w waUser) WebAuthnCredentials() []webauthn.Credential {
	var creds []webauthn.Credential
	for _, f := range w.factors {
		if f.Kind != store.FactorWebAuthn {
			continue
		}
		var c webauthn.Credential
		if json.Unmarshal(f.Credential, &c) == nil {
			creds = append(creds, c)
		}
	}
	return creds
}

type keyCeremony struct {
	Label   string               `json:"label,omitempty"`
	Session webauthn.SessionData `json:"session"`
}

// startCeremony stores a one-time ceremony bound to the current browser session.
func (s *Service) startCeremony(w http.ResponseWriter, r *http.Request, cur Signed, purpose string, c keyCeremony) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	id := secret.NewToken()
	if err := s.opts.Store.SaveCeremony(r.Context(), secret.Hash(id), secret.Hash(cur.Token), purpose, data, flowCookieTTL); err != nil {
		return err
	}
	s.setCookie(w, webauthnCookie, id, flowCookieTTL)
	return nil
}

// takeCeremony consumes the ceremony the browser started; it works once, and only from
// the session that started it.
func (s *Service) takeCeremony(w http.ResponseWriter, r *http.Request, cur Signed, purpose string) (keyCeremony, error) {
	var c keyCeremony
	cookie, err := r.Cookie(webauthnCookie)
	s.clearCookie(w, webauthnCookie)
	if err != nil {
		return c, errFlowExpired
	}
	data, err := s.opts.Store.ConsumeCeremony(r.Context(), secret.Hash(cookie.Value), secret.Hash(cur.Token), purpose)
	if err != nil {
		return c, errFlowExpired
	}
	return c, json.Unmarshal(data, &c)
}

func (s *Service) enrollKeyPage(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		s.opts.UI.Error(w, r, http.StatusNotFound, "err.nokeys")
		return
	}
	if _, ok := s.factorSession(w, r); !ok {
		return
	}
	s.opts.UI.Render(w, r, http.StatusOK, "enroll_key", ui.Page{Title: "key.title", Data: map[string]string{}})
}

func (s *Service) enrollKeyBegin(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		http.Error(w, "security keys unavailable", http.StatusNotFound)
		return
	}
	cur, ok := s.factorSession(w, r)
	if !ok {
		return
	}
	var body struct{ Label string }
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
	factors, err := s.opts.Store.Factors(r.Context(), cur.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	user := waUser{cur.User, factors}
	var exclude []protocol.CredentialDescriptor
	for _, c := range user.WebAuthnCredentials() {
		exclude = append(exclude, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: c.ID})
	}
	options, session, err := s.webauthn.BeginRegistration(user, webauthn.WithExclusions(exclude))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.startCeremony(w, r, cur, purposeRegister, keyCeremony{Label: clampLabel(body.Label, "Security key"), Session: *session}); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, options)
}

func (s *Service) enrollKeyFinish(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		http.Error(w, "security keys unavailable", http.StatusNotFound)
		return
	}
	cur, ok := s.factorSession(w, r)
	if !ok {
		return
	}
	c, err := s.takeCeremony(w, r, cur, purposeRegister)
	if err != nil {
		http.Error(w, "ceremony expired", http.StatusBadRequest)
		return
	}
	factors, err := s.opts.Store.Factors(r.Context(), cur.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cred, err := s.webauthn.FinishRegistration(waUser{cur.User, factors}, c.Session, r)
	if err != nil {
		s.opts.Logger.Warn("security key registration failed", "err", err)
		http.Error(w, "verification failed", http.StatusBadRequest)
		return
	}
	data, _ := json.Marshal(cred)
	if _, err := s.opts.Store.AddFactor(r.Context(), cur.User.ID, store.FactorWebAuthn, c.Label, nil, data); err != nil {
		s.fail(w, r, err)
		return
	}
	if s.factorAdded(w, r, cur, store.FactorWebAuthn) {
		writeJSON(w, map[string]string{"next": "/account"})
	}
}

func (s *Service) mfaWebAuthnBegin(m mfaMode) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.webauthn == nil {
			http.Error(w, "security keys unavailable", http.StatusNotFound)
			return
		}
		cur, ok := s.mfaSession(w, r, m)
		if !ok {
			return
		}
		factors, err := s.opts.Store.Factors(r.Context(), cur.User.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		options, session, err := s.webauthn.BeginLogin(waUser{cur.User, factors})
		if err != nil {
			http.Error(w, "no security key registered", http.StatusBadRequest)
			return
		}
		if err := s.startCeremony(w, r, cur, purposeLogin, keyCeremony{Session: *session}); err != nil {
			s.fail(w, r, err)
			return
		}
		writeJSON(w, options)
	}
}

func (s *Service) mfaWebAuthnFinish(m mfaMode) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.webauthn == nil {
			http.Error(w, "security keys unavailable", http.StatusNotFound)
			return
		}
		cur, ok := s.mfaSession(w, r, m)
		if !ok {
			return
		}
		cred, err := s.opts.Store.PasswordCredential(r.Context(), cur.User.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if locked(cred.MFALockedUntil) {
			http.Error(w, "locked; try again later", http.StatusTooManyRequests)
			return
		}
		c, err := s.takeCeremony(w, r, cur, purposeLogin)
		if err != nil {
			http.Error(w, "ceremony expired", http.StatusBadRequest)
			return
		}
		factors, err := s.opts.Store.Factors(r.Context(), cur.User.ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		used, err := s.webauthn.FinishLogin(waUser{cur.User, factors}, c.Session, r)
		if err == nil && used.Authenticator.CloneWarning {
			err = errors.New("signature counter went backwards: the key may be cloned")
		}
		if err != nil {
			if rerr := s.opts.Store.RecordMFAFailure(r.Context(), cur.User.ID, mfaLockout); rerr != nil {
				s.fail(w, r, rerr)
				return
			}
			s.opts.Logger.Warn("second-factor check failed: security key", "user", cur.User.ID, "err", err)
			s.record(r, cur.User, "", "auth.mfa", "security key", audit.Denied, false)
			http.Error(w, "verification failed", http.StatusUnauthorized)
			return
		}
		for _, f := range factors {
			var stored webauthn.Credential
			if f.Kind == store.FactorWebAuthn && json.Unmarshal(f.Credential, &stored) == nil && bytes.Equal(stored.ID, used.ID) {
				data, _ := json.Marshal(used)
				_ = s.opts.Store.UpdateFactorCredential(r.Context(), f.ID, data)
			}
		}
		s.passMFA(w, r, m, cur, safeNext(r.URL.Query().Get("next")))
	}
}
