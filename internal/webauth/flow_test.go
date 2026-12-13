package webauth_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/testutil/testdb"
	"github.com/hirapHoriuchi/toolkeep/internal/ui"
	"github.com/hirapHoriuchi/toolkeep/internal/webauth"
)

const (
	rootEmail    = "root@example.com"
	rootPassword = "dummy-root-password"
	setupToken   = "dummy-setup-token"
)

// mailbox captures e-mail instead of sending it. Security notices are sent in the
// background, so lookups search the newest message that matches.
type mailbox struct {
	mu   sync.Mutex
	sent []sentMail
}

type sentMail struct{ to, body string }

func (m *mailbox) Send(_ context.Context, to, _, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentMail{to, body})
	return nil
}

// count returns how many messages were sent.
func (m *mailbox) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sent)
}

// find returns the first submatch of the newest message matching re, and its recipient.
func (m *mailbox) find(re *regexp.Regexp) (match, to string, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.sent) - 1; i >= 0; i-- {
		if c := re.FindStringSubmatch(m.sent[i].body); c != nil {
			return c[1], m.sent[i].to, true
		}
	}
	return "", "", false
}

var (
	codePattern = regexp.MustCompile(`\b(\d{6})\b`)
	linkPattern = regexp.MustCompile(`https?://\S+(/password/set\?token=\S+)`)
)

func (m *mailbox) code(t *testing.T) string {
	t.Helper()
	c, _, ok := m.find(codePattern)
	if !ok {
		t.Fatal("no code in any mail")
	}
	return c
}

// waitLink waits for a new password link mailed after the first `after` messages, as
// reset requests are handled in the background. It returns the link's path and recipient.
func (m *mailbox) waitLink(t *testing.T, after int) (string, string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		m.mu.Lock()
		for i := len(m.sent) - 1; i >= after; i-- {
			if c := linkPattern.FindStringSubmatch(m.sent[i].body); c != nil {
				m.mu.Unlock()
				return c[1], m.sent[i].to
			}
		}
		m.mu.Unlock()
	}
	t.Fatal("no password link was mailed")
	return "", ""
}

type site struct {
	t      *testing.T
	url    string
	client *http.Client
	mail   *mailbox
	db     *store.Store
	svc    *webauth.Service
}

func newSite(t *testing.T) *site {
	t.Helper()
	db := testdb.New(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	box, _ := secret.NewBox(bytes.Repeat([]byte{1}, secret.KeySize))
	pages, err := ui.New(logger)
	if err != nil {
		t.Fatal(err)
	}
	mail := &mailbox{}
	mux := http.NewServeMux()
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	public, _ := url.Parse(ts.URL)
	svc, err := webauth.New(webauth.Options{Store: db, Box: box, Mailer: mail, UI: pages, PublicURL: public, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	svc.Routes(mux)
	if err := db.SetSetupToken(context.Background(), secret.Hash(setupToken)); err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &site{t: t, url: ts.URL, client: client, mail: mail, db: db, svc: svc}
}

// post submits a form and returns the status, redirect target and body.
func (s *site) post(path string, form url.Values) (int, string, string) {
	s.t.Helper()
	resp, err := s.client.PostForm(s.url+path, form)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Location"), string(body)
}

func (s *site) get(path string) (int, string, string) {
	s.t.Helper()
	resp, err := s.client.Get(s.url + path)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Location"), string(body)
}

func (s *site) sessionCookie() string {
	u, _ := url.Parse(s.url)
	for _, c := range s.client.Jar.Cookies(u) {
		if c.Name == "toolkeep_session" {
			return c.Value
		}
	}
	return ""
}

func (s *site) setup() {
	s.t.Helper()
	code, _, body := s.post("/setup", url.Values{
		"token": {setupToken}, "email": {rootEmail}, "password": {rootPassword}, "password2": {rootPassword},
	})
	if code != http.StatusOK {
		s.t.Fatalf("setup: %d %s", code, body)
	}
}

func TestSetupRejectsWrongToken(t *testing.T) {
	s := newSite(t)
	code, _, _ := s.post("/setup", url.Values{
		"token": {"wrong"}, "email": {rootEmail}, "password": {rootPassword}, "password2": {rootPassword},
	})
	if code != http.StatusForbidden {
		t.Errorf("status %d, want 403", code)
	}
	if code, _, _ := s.post("/setup", url.Values{
		"token": {setupToken}, "email": {rootEmail}, "password": {"short"}, "password2": {"short"},
	}); code != http.StatusBadRequest {
		t.Errorf("weak password: %d", code)
	}
}

func TestRootSignInWithEmailCode(t *testing.T) {
	s := newSite(t)
	s.setup()

	// Without a factor, root can only see the account page, which asks for one.
	if code, _, body := s.get("/account"); code != http.StatusOK || !strings.Contains(body, "No second factor") {
		t.Fatalf("account page without factor: %d", code)
	}

	// Enrol e-mail codes; the mailbox must work before it is relied on.
	if code, _, body := s.post("/account/factors/email", nil); code != http.StatusOK {
		t.Fatalf("enrol start: %d %s", code, body)
	}
	if code, loc, _ := s.post("/account/factors/email/confirm", url.Values{"code": {s.mail.code(t)}}); code != http.StatusSeeOther || loc != "/account" {
		t.Fatalf("enrol confirm: %d %s", code, loc)
	}

	s.post("/logout", nil)
	if code, loc, _ := s.post("/login/password", url.Values{"email": {rootEmail}, "password": {rootPassword}}); code != http.StatusSeeOther || loc != "/login/mfa?next=%2Faccount" {
		t.Fatalf("password step: %d %s", code, loc)
	}
	pending := s.sessionCookie()
	if code, loc, _ := s.get("/account"); code != http.StatusSeeOther || loc != "/login/mfa" {
		t.Fatalf("pending session reached the account page: %d %s", code, loc)
	}

	s.post("/login/mfa/email", nil)
	if code, _, _ := s.post("/login/mfa/verify", url.Values{"code": {"000000"}}); code != http.StatusUnauthorized {
		t.Errorf("wrong code: %d", code)
	}
	if code, loc, _ := s.post("/login/mfa/verify", url.Values{"code": {s.mail.code(t)}}); code != http.StatusSeeOther || loc != "/account" {
		t.Fatalf("code step: %d %s", code, loc)
	}
	if s.sessionCookie() == pending {
		t.Error("session token was not rotated after the second factor")
	}
	if code, _, _ := s.get("/account"); code != http.StatusOK {
		t.Errorf("account after sign-in: %d", code)
	}
}

func TestRootLockout(t *testing.T) {
	s := newSite(t)
	s.setup()
	s.post("/logout", nil)
	for range 5 {
		if code, _, _ := s.post("/login/password", url.Values{"email": {rootEmail}, "password": {"wrong-password-123"}}); code != http.StatusUnauthorized {
			t.Fatalf("wrong password: %d", code)
		}
	}
	if code, _, _ := s.post("/login/password", url.Values{"email": {rootEmail}, "password": {rootPassword}}); code != http.StatusTooManyRequests {
		t.Errorf("correct password while locked: %d, want 429", code)
	}
}

func TestUnknownEmailLooksLikeWrongPassword(t *testing.T) {
	s := newSite(t)
	s.setup()
	s.post("/logout", nil)
	_, _, unknown := s.post("/login/password", url.Values{"email": {"nobody@example.com"}, "password": {rootPassword}})
	_, _, wrong := s.post("/login/password", url.Values{"email": {rootEmail}, "password": {"wrong-password-123"}})
	if !strings.Contains(unknown, "wrong") || !strings.Contains(wrong, "wrong") {
		t.Error("both failures must show the same message")
	}
}

func TestOpenRedirectIsBlocked(t *testing.T) {
	s := newSite(t)
	s.setup()
	// A signed-out user sent to /login?next=https://evil... must not be bounced off-site.
	_, _, body := s.get("/login?next=https://evil.example/")
	if strings.Contains(body, "evil.example") {
		t.Error("external next URL carried into the sign-in page")
	}
}

// enrolEmail registers e-mail codes as root's first factor and signs out.
func (s *site) enrolEmail() {
	s.t.Helper()
	if code, _, body := s.post("/account/factors/email", nil); code != http.StatusOK {
		s.t.Fatalf("enrol start: %d %s", code, body)
	}
	if code, loc, _ := s.post("/account/factors/email/confirm", url.Values{"code": {s.mail.code(s.t)}}); code != http.StatusSeeOther || loc != "/account" {
		s.t.Fatalf("enrol confirm: %d %s", code, loc)
	}
	s.post("/logout", nil)
}

func TestMFALockoutSurvivesPasswordReentry(t *testing.T) {
	s := newSite(t)
	s.setup()
	s.enrolEmail()
	for round := range 4 {
		if code, _, _ := s.post("/login/password", url.Values{"email": {rootEmail}, "password": {rootPassword}}); code != http.StatusSeeOther {
			if round == 0 {
				t.Fatalf("password step: %d", code)
			}
			if code != http.StatusTooManyRequests {
				t.Fatalf("round %d: password step returned %d", round, code)
			}
			return // locked, as it should be
		}
		for range 2 {
			s.post("/login/mfa/verify", url.Values{"code": {"000000"}})
		}
	}
	t.Error("wrong codes across password re-entries did not lock the account")
}

func TestEnrollmentSessionCannotReachOtherPages(t *testing.T) {
	s := newSite(t)
	s.setup()
	// Before any second factor exists, root may manage factors but nothing else.
	if code, _, _ := s.get("/account"); code != http.StatusOK {
		t.Errorf("account page: %d", code)
	}
	if code, loc, _ := s.get("/account/reauth"); code != http.StatusSeeOther || loc != "/login/password" {
		t.Errorf("reauth from enrollment: %d %s", code, loc)
	}
}
