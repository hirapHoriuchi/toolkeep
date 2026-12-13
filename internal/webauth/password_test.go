package webauth_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/webauth"
)

const (
	userEmail    = "ann@example.com"
	userPassword = "dummy-user-password"
)

// invite registers a user and e-mails them an invitation, returning the link's path.
func (s *site) invite(email string) (store.User, string) {
	s.t.Helper()
	u, err := s.db.CreateUser(context.Background(), email, "")
	if err != nil {
		s.t.Fatal(err)
	}
	before := s.mail.count()
	purpose, err := s.svc.SendPasswordLink(context.Background(), u)
	if err != nil || purpose != store.PasswordInvite {
		s.t.Fatalf("invite: %q %v", purpose, err)
	}
	link, to := s.mail.waitLink(s.t, before)
	if to != email {
		s.t.Fatalf("invitation went to %q, want %q", to, email)
	}
	return u, link
}

// choosePassword submits the form behind a password link.
func (s *site) choosePassword(link, password string) (int, string, string) {
	s.t.Helper()
	q, err := url.ParseQuery(strings.TrimPrefix(link, "/password/set?"))
	if err != nil {
		s.t.Fatal(err)
	}
	return s.post("/password/set", url.Values{"token": {q.Get("token")}, "password": {password}, "password2": {password}})
}

// signInWithCode signs in with a password and an e-mailed code.
func (s *site) signInWithCode(email, password string) {
	s.t.Helper()
	if code, loc, body := s.post("/login/password", url.Values{"email": {email}, "password": {password}}); code != http.StatusSeeOther || !strings.HasPrefix(loc, "/login/mfa") {
		s.t.Fatalf("password step: %d %s %s", code, loc, body)
	}
	s.post("/login/mfa/email", nil)
	if code, loc, _ := s.post("/login/mfa/verify", url.Values{"code": {s.mail.code(s.t)}}); code != http.StatusSeeOther || loc != "/account" {
		s.t.Fatalf("code step: %d %s", code, loc)
	}
}

func TestInvitedUserChoosesPasswordAndSignsIn(t *testing.T) {
	s := newSite(t)
	s.setup()
	s.post("/logout", nil)
	_, link := s.invite(userEmail)

	// Opening the link changes nothing, so mail scanners cannot use it up.
	for range 2 {
		if code, _, body := s.get(link); code != http.StatusOK || !strings.Contains(body, userEmail) {
			t.Fatalf("link page: %d", code)
		}
	}
	q, _ := url.ParseQuery(strings.TrimPrefix(link, "/password/set?"))
	if code, _, _ := s.post("/password/set", url.Values{"token": {q.Get("token")}, "password": {userPassword}, "password2": {"something-else-entirely"}}); code != http.StatusBadRequest {
		t.Errorf("mismatched passwords: %d", code)
	}
	if code, _, _ := s.choosePassword(link, "short"); code != http.StatusBadRequest {
		t.Errorf("weak password: %d", code)
	}

	// Choosing a password leads straight to registering a second factor, and to nothing else.
	if code, loc, _ := s.choosePassword(link, userPassword); code != http.StatusSeeOther || loc != "/account" {
		t.Fatalf("choose password: %d %s", code, loc)
	}
	if code, _, body := s.get("/account"); code != http.StatusOK || !strings.Contains(body, "No second factor") {
		t.Fatalf("account page without factor: %d", code)
	}
	if code, _, _ := s.choosePassword(link, "another-dummy-password"); code != http.StatusNotFound {
		t.Errorf("link used twice: %d", code)
	}
	s.enrolEmail()

	s.signInWithCode(userEmail, userPassword)
	if code, _, body := s.get("/account"); code != http.StatusOK || !strings.Contains(body, "/connections") {
		t.Errorf("signed-in account page: %d", code)
	}
	if code, _, _ := s.get("/account/factors/totp"); code != http.StatusOK {
		t.Errorf("a password user may manage second factors (fresh check): %d", code)
	}
}

func TestPasswordSignInKeepsNextAcrossSecondFactor(t *testing.T) {
	s := newSite(t)
	s.setup()
	s.post("/logout", nil)
	_, link := s.invite(userEmail)
	s.choosePassword(link, userPassword)
	s.enrolEmail()

	next := "/oauth/authorize?client_id=c&state=x"
	_, loc, _ := s.post("/login/password", url.Values{"email": {userEmail}, "password": {userPassword}, "next": {next}})
	if loc != "/login/mfa?next="+url.QueryEscape(next) {
		t.Fatalf("password step redirect: %s", loc)
	}
	s.post("/login/mfa/email", url.Values{"next": {next}})
	if code, loc, _ := s.post("/login/mfa/verify", url.Values{"code": {s.mail.code(t)}, "next": {next}}); code != http.StatusSeeOther || loc != next {
		t.Errorf("after the second factor: %d %s, want %s", code, loc, next)
	}
}

func TestForgotPassword(t *testing.T) {
	s := newSite(t)
	s.setup()
	s.post("/logout", nil)
	_, link := s.invite(userEmail)
	s.choosePassword(link, userPassword)
	s.enrolEmail()
	if _, err := s.db.CreateUser(context.Background(), "sso-only@example.com", ""); err != nil {
		t.Fatal(err)
	}

	// Every address gets the same answer; only a user who has a password gets mail.
	var answers []string
	for _, email := range []string{"nobody@example.com", rootEmail, "sso-only@example.com"} {
		before := s.mail.count()
		code, _, body := s.post("/password/forgot", url.Values{"email": {email}})
		if code != http.StatusOK {
			t.Fatalf("forgot %s: %d", email, code)
		}
		answers = append(answers, body)
		time.Sleep(200 * time.Millisecond)
		if s.mail.count() != before {
			t.Errorf("mail sent for %s", email)
		}
	}
	before := s.mail.count()
	_, _, body := s.post("/password/forgot", url.Values{"email": {"ANN@example.com"}})
	answers = append(answers, body)
	for _, a := range answers[1:] {
		if a != answers[0] {
			t.Error("the answer depends on the address")
		}
	}
	reset, to := s.mail.waitLink(t, before)
	if to != userEmail {
		t.Fatalf("reset link went to %q", to)
	}

	// A second request moments later sends nothing.
	before = s.mail.count()
	s.post("/password/forgot", url.Values{"email": {userEmail}})
	time.Sleep(200 * time.Millisecond)
	if s.mail.count() != before {
		t.Error("a second reset link was sent at once")
	}

	// Resetting keeps the second factor: the user signs in again with both.
	const newPassword = "dummy-new-password"
	if code, _, body := s.choosePassword(reset, newPassword); code != http.StatusOK || !strings.Contains(body, "/login/password") {
		t.Fatalf("reset: %d", code)
	}
	if code, _, _ := s.post("/login/password", url.Values{"email": {userEmail}, "password": {userPassword}}); code != http.StatusUnauthorized {
		t.Errorf("old password after reset: %d", code)
	}
	s.signInWithCode(userEmail, newPassword)
}

func TestResetSignsOutEverywhere(t *testing.T) {
	s := newSite(t)
	s.setup()
	s.post("/logout", nil)
	u, link := s.invite(userEmail)
	s.choosePassword(link, userPassword)
	s.enrolEmail()
	s.signInWithCode(userEmail, userPassword)
	if code, _, _ := s.get("/account"); code != http.StatusOK {
		t.Fatalf("signed in: %d", code)
	}
	before := s.mail.count()
	if _, err := s.svc.SendPasswordLink(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	reset, _ := s.mail.waitLink(t, before)
	s.choosePassword(reset, "dummy-new-password")
	if code, loc, _ := s.get("/account"); code != http.StatusSeeOther || !strings.HasPrefix(loc, "/login") {
		t.Errorf("session survived a password reset: %d %s", code, loc)
	}
}

func TestPasswordLinkRules(t *testing.T) {
	s := newSite(t)
	s.setup()
	ctx := context.Background()
	root, err := s.db.UserByEmail(ctx, rootEmail)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.svc.SendPasswordLink(ctx, root); !errors.Is(err, webauth.ErrRootPassword) {
		t.Errorf("root: %v", err)
	}

	// A newer link replaces the older one.
	u, first := s.invite(userEmail)
	before := s.mail.count()
	if _, err := s.svc.SendPasswordLink(ctx, u); err != nil {
		t.Fatal(err)
	}
	second, _ := s.mail.waitLink(t, before)
	if code, _, _ := s.get(first); code != http.StatusNotFound {
		t.Errorf("replaced link still works: %d", code)
	}

	// Disabling the user voids the link, also after re-enabling.
	if err := s.db.SetUserDisabled(ctx, u.ID, true); err != nil {
		t.Fatal(err)
	}
	u, _ = s.db.UserByID(ctx, u.ID)
	if _, err := s.svc.SendPasswordLink(ctx, u); !errors.Is(err, webauth.ErrUserDisabled) {
		t.Errorf("disabled user: %v", err)
	}
	_ = s.db.SetUserDisabled(ctx, u.ID, false)
	if code, _, _ := s.choosePassword(second, userPassword); code != http.StatusNotFound {
		t.Errorf("link of a disabled user: %d", code)
	}
	if code, _, _ := s.get("/password/set?token=forged"); code != http.StatusNotFound {
		t.Errorf("unknown token: %d", code)
	}
}

func TestUserWithoutPasswordCannotUsePasswordSignIn(t *testing.T) {
	s := newSite(t)
	s.setup()
	s.post("/logout", nil)
	if _, err := s.db.CreateUser(context.Background(), "sso-only@example.com", ""); err != nil {
		t.Fatal(err)
	}
	_, _, body := s.post("/login/password", url.Values{"email": {"sso-only@example.com"}, "password": {userPassword}})
	_, _, wrong := s.post("/login/password", url.Values{"email": {rootEmail}, "password": {"wrong-password-123"}})
	if !strings.Contains(body, "wrong") || !strings.Contains(wrong, "wrong") {
		t.Error("a user without a password must look like a wrong password")
	}
}

func TestResetFactorsAsksForANewOne(t *testing.T) {
	s := newSite(t)
	s.setup()
	s.post("/logout", nil)
	u, link := s.invite(userEmail)
	s.choosePassword(link, userPassword)
	s.enrolEmail()
	s.signInWithCode(userEmail, userPassword)

	if err := s.db.ResetFactors(context.Background(), u.ID); err != nil {
		t.Fatal(err)
	}
	if code, loc, _ := s.get("/account"); code != http.StatusSeeOther || !strings.HasPrefix(loc, "/login") {
		t.Errorf("session survived a factor reset: %d %s", code, loc)
	}
	if code, loc, _ := s.post("/login/password", url.Values{"email": {userEmail}, "password": {userPassword}}); code != http.StatusSeeOther || loc != "/account" {
		t.Fatalf("sign-in after factor reset: %d %s, want enrollment", code, loc)
	}
	if code, _, body := s.get("/account"); code != http.StatusOK || !strings.Contains(body, "No second factor") {
		t.Errorf("account page after factor reset: %d", code)
	}
	root, _ := s.db.UserByEmail(context.Background(), rootEmail)
	if err := s.db.ResetFactors(context.Background(), root.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("root's factors reset outside the shell: %v", err)
	}
}

func TestPasswordUserLockout(t *testing.T) {
	s := newSite(t)
	s.setup()
	s.post("/logout", nil)
	_, link := s.invite(userEmail)
	s.choosePassword(link, userPassword)
	s.enrolEmail()
	for range 5 {
		s.post("/login/password", url.Values{"email": {userEmail}, "password": {"wrong-password-123"}})
	}
	if code, _, _ := s.post("/login/password", url.Values{"email": {userEmail}, "password": {userPassword}}); code != http.StatusTooManyRequests {
		t.Errorf("correct password while locked: %d, want 429", code)
	}
}
