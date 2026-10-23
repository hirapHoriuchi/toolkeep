package webauth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image/png"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"
	"github.com/pquerna/otp/totp"

	"drawbridge/internal/store"
	"drawbridge/internal/ui"
)

// TOTP parameters: 30-second steps, one step of clock skew either way.
const (
	totpPeriod = 30
	totpSkew   = 1
	qrSize     = 240
	maxLabel   = 64
)

type factorView struct {
	ID, Label, LastUsed string
}

func (s *Service) accountPage(w http.ResponseWriter, r *http.Request) {
	u, ok := s.RequireUser(w, r)
	if !ok {
		return
	}
	data := map[string]any{"Email": u.Email, "Root": u.IsRoot, "KeysAvailable": s.webauthn != nil}
	if u.IsRoot {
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

// requireRoot returns the signed-in root user for factor management pages.
func (s *Service) requireRoot(w http.ResponseWriter, r *http.Request) (store.User, bool) {
	u, ok := s.RequireUser(w, r)
	if ok && !u.IsRoot {
		s.opts.UI.Error(w, r, http.StatusForbidden, "err.notfound")
		return store.User{}, false
	}
	return u, ok
}

func (s *Service) deleteFactor(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoot(w, r)
	if !ok {
		return
	}
	switch err := s.opts.Store.DeleteFactor(r.Context(), u.ID, r.PathValue("id")); {
	case errors.Is(err, store.ErrLastFactor):
		s.opts.UI.Error(w, r, http.StatusConflict, "err.last")
	case errors.Is(err, store.ErrNotFound):
		s.opts.UI.Error(w, r, http.StatusNotFound, "err.notfound")
	case err != nil:
		s.fail(w, r, err)
	default:
		s.opts.Logger.Warn("root removed a second factor", "factor", r.PathValue("id"))
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	}
}

// --- e-mail codes ---

// enrollEmailStart proves the mailbox works before relying on it for sign-in.
func (s *Service) enrollEmailStart(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoot(w, r)
	if !ok {
		return
	}
	if err := s.sendCode(r, u); err != nil {
		s.opts.Logger.Error("sending e-mail code failed", "err", err)
		s.opts.UI.Error(w, r, http.StatusBadGateway, "err.mail")
		return
	}
	s.opts.UI.Render(w, r, http.StatusOK, "enroll_email", ui.Page{Title: "acct.add", Data: map[string]string{"Email": u.Email}})
}

func (s *Service) enrollEmailConfirm(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoot(w, r)
	if !ok {
		return
	}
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
	s.opts.Logger.Warn("root added a second factor", "kind", store.FactorEmailOTP)
	http.Redirect(w, r, "/account", http.StatusSeeOther)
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
	u, ok := s.requireRoot(w, r)
	if !ok {
		return
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "Drawbridge (" + s.opts.PublicURL.Host + ")", AccountName: u.Email})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.renderTOTP(w, r, http.StatusOK, "", u, key.Secret(), "Authenticator app")
}

func (s *Service) renderTOTP(w http.ResponseWriter, r *http.Request, status int, errKey string, u store.User, secretB32, label string) {
	key, err := otp.NewKeyFromURL("otpauth://totp/" + urlPathEscape("Drawbridge:"+u.Email) +
		"?secret=" + secretB32 + "&issuer=Drawbridge&period=30&digits=6&algorithm=SHA1")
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
	s.opts.UI.Render(w, r, status, "enroll_totp", ui.Page{Title: "totp.title", Error: errKey, Data: map[string]string{
		"QR":         "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()),
		"Secret":     secretB32,
		"Label":      label,
		"Enrollment": base64.RawURLEncoding.EncodeToString(s.opts.Box.Seal(enrollment, []byte("totp-enrollment"))),
	}})
}

func (s *Service) enrollTOTPSubmit(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoot(w, r)
	if !ok {
		return
	}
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
	s.opts.Logger.Warn("root added a second factor", "kind", store.FactorTOTP)
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// checkTOTP verifies a code against a stored factor and rejects replays of a code that
// was already accepted.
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
	return true, s.opts.Store.UpdateFactorCredential(r.Context(), f.ID, state)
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
	UserID  string               `json:"user_id"`
	Label   string               `json:"label,omitempty"`
	Session webauthn.SessionData `json:"session"`
}

func (s *Service) enrollKeyPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireRoot(w, r); !ok {
		return
	}
	if s.webauthn == nil {
		s.opts.UI.Error(w, r, http.StatusNotFound, "err.nokeys")
		return
	}
	s.opts.UI.Render(w, r, http.StatusOK, "enroll_key", ui.Page{Title: "key.title", Data: map[string]string{}})
}

func (s *Service) enrollKeyBegin(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoot(w, r)
	if !ok {
		return
	}
	if s.webauthn == nil {
		s.opts.UI.Error(w, r, http.StatusNotFound, "err.nokeys")
		return
	}
	var body struct{ Label string }
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
	factors, err := s.opts.Store.Factors(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	user := waUser{u, factors}
	var exclude []protocol.CredentialDescriptor
	for _, c := range user.WebAuthnCredentials() {
		exclude = append(exclude, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: c.ID})
	}
	options, session, err := s.webauthn.BeginRegistration(user, webauthn.WithExclusions(exclude))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.setSealed(w, webauthnCookie, keyCeremony{UserID: u.ID, Label: clampLabel(body.Label, "Security key"), Session: *session}); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, options)
}

func (s *Service) enrollKeyFinish(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireRoot(w, r)
	if !ok {
		return
	}
	if s.webauthn == nil {
		s.opts.UI.Error(w, r, http.StatusNotFound, "err.nokeys")
		return
	}
	var c keyCeremony
	if err := s.takeSealed(w, r, webauthnCookie, &c); err != nil || c.UserID != u.ID {
		http.Error(w, "ceremony expired", http.StatusBadRequest)
		return
	}
	factors, err := s.opts.Store.Factors(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cred, err := s.webauthn.FinishRegistration(waUser{u, factors}, c.Session, r)
	if err != nil {
		s.opts.Logger.Warn("security key registration failed", "err", err)
		http.Error(w, "verification failed", http.StatusBadRequest)
		return
	}
	data, _ := json.Marshal(cred)
	if _, err := s.opts.Store.AddFactor(r.Context(), u.ID, store.FactorWebAuthn, c.Label, nil, data); err != nil {
		s.fail(w, r, err)
		return
	}
	s.opts.Logger.Warn("root added a second factor", "kind", store.FactorWebAuthn)
	writeJSON(w, map[string]string{"next": "/account"})
}

func (s *Service) mfaWebAuthnBegin(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.pendingRoot(w, r)
	if !ok {
		return
	}
	if s.webauthn == nil {
		s.opts.UI.Error(w, r, http.StatusNotFound, "err.nokeys")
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
	if err := s.setSealed(w, webauthnCookie, keyCeremony{UserID: cur.User.ID, Session: *session}); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, options)
}

func (s *Service) mfaWebAuthnFinish(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.pendingRoot(w, r)
	if !ok {
		return
	}
	if s.webauthn == nil {
		s.opts.UI.Error(w, r, http.StatusNotFound, "err.nokeys")
		return
	}
	var c keyCeremony
	if err := s.takeSealed(w, r, webauthnCookie, &c); err != nil || c.UserID != cur.User.ID {
		http.Error(w, "ceremony expired", http.StatusBadRequest)
		return
	}
	factors, err := s.opts.Store.Factors(r.Context(), cur.User.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	cred, err := s.webauthn.FinishLogin(waUser{cur.User, factors}, c.Session, r)
	verified := err == nil
	if rerr := s.opts.Store.RecordRootLogin(r.Context(), cur.User.ID, verified, rootMaxFailures, rootLockFor); rerr != nil {
		s.fail(w, r, rerr)
		return
	}
	if !verified {
		s.opts.Logger.Warn("root sign-in failed: security key", "err", err)
		http.Error(w, "verification failed", http.StatusUnauthorized)
		return
	}
	for _, f := range factors {
		var stored webauthn.Credential
		if f.Kind == store.FactorWebAuthn && json.Unmarshal(f.Credential, &stored) == nil && bytes.Equal(stored.ID, cred.ID) {
			data, _ := json.Marshal(cred)
			_ = s.opts.Store.UpdateFactorCredential(r.Context(), f.ID, data)
		}
	}
	s.completeMFA(w, r, cur)
}
