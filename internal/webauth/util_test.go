package webauth

import (
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"

	"github.com/hirapHoriuchi/toolkeep/internal/store"
)

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"":                     "/account",
		"/oauth/authorize?x=1": "/oauth/authorize?x=1",
		"https://evil.example": "/account",
		"//evil.example/path":  "/account",
		"/\\evil.example":      "/account",
		"javascript:alert(1)":  "/account",
		"/\t/evil.example":     "/account", // browsers drop the tab, leaving //evil.example
		"/\n/evil.example":     "/account",
		"/%09/evil.example":    "/%09/evil.example", // still escaped, so still a path
		"/ok/\\evil":           "/account",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMatchTOTP(t *testing.T) {
	const seed = "JBSWY3DPEHPK3PXP" // RFC test-style dummy seed
	now := time.Unix(1_700_000_000, 0)
	step := uint64(now.Unix()) / totpPeriod
	code := func(c uint64) string {
		s, _ := hotp.GenerateCodeCustom(seed, c, hotp.ValidateOpts{Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		return s
	}

	if got, ok := matchTOTP(seed, code(step), now, 0); !ok || got != step {
		t.Errorf("current code rejected: %d %v", got, ok)
	}
	if _, ok := matchTOTP(seed, code(step-1), now, 0); !ok {
		t.Error("previous step should be accepted for clock skew")
	}
	if _, ok := matchTOTP(seed, code(step-2), now, 0); ok {
		t.Error("code two steps old accepted")
	}
	if _, ok := matchTOTP(seed, code(step), now, step); ok {
		t.Error("replayed code accepted")
	}
	if _, ok := matchTOTP(seed, "12345", now, 0); ok {
		t.Error("short code accepted")
	}
}

func TestEmailFrom(t *testing.T) {
	yes, no := true, false
	tests := []struct {
		kind   string
		claims idClaims
		want   string
		ok     bool
	}{
		{store.ProviderGoogle, idClaims{Email: "a@example.com", EmailVerified: &yes}, "a@example.com", true},
		{store.ProviderGoogle, idClaims{Email: "a@example.com", EmailVerified: &no}, "", false},
		{store.ProviderOIDC, idClaims{Email: "a@example.com"}, "", false}, // verification required
		{store.ProviderMicrosoft, idClaims{Email: "a@example.com", EmailDomainVerified: &yes}, "a@example.com", true},
		{store.ProviderMicrosoft, idClaims{Email: "a@example.com", PreferredUsername: "upn@example.com"}, "upn@example.com", true},               // unverified domain: use the UPN
		{store.ProviderMicrosoft, idClaims{Email: "a@example.com", EmailDomainVerified: &yes, IDP: "https://sts.windows.net/other/"}, "", false}, // guest
		{store.ProviderMicrosoft, idClaims{PreferredUsername: "b@example.com"}, "b@example.com", true},
		{store.ProviderMicrosoft, idClaims{PreferredUsername: "not-an-email"}, "", false},
	}
	for _, tt := range tests {
		got, ok := emailFrom(tt.kind, tt.claims)
		if got != tt.want || ok != tt.ok {
			t.Errorf("emailFrom(%s, %+v) = %q, %v", tt.kind, tt.claims, got, ok)
		}
	}
}

func TestIssuerFor(t *testing.T) {
	if got, _ := IssuerFor(store.ProviderMicrosoft, "11111111-2222-3333-4444-555555555555", "", false); got != "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0" {
		t.Errorf("microsoft issuer %q", got)
	}
	for _, tenant := range []string{"", "common", "organizations", "consumers", "x/y"} {
		if _, err := IssuerFor(store.ProviderMicrosoft, tenant, "", false); err == nil {
			t.Errorf("tenant %q accepted; multi-tenant issuers would admit any organisation", tenant)
		}
	}
	if _, err := IssuerFor(store.ProviderOIDC, "", "http://idp.test", false); err == nil {
		t.Error("plain-http issuer accepted without opt-in")
	}
	if got, err := IssuerFor(store.ProviderOIDC, "", "https://idp.test/", false); err != nil || got != "https://idp.test" {
		t.Errorf("oidc issuer %q, %v", got, err)
	}
}

func TestClampLabel(t *testing.T) {
	if got := clampLabel("  ", "fallback"); got != "fallback" {
		t.Errorf("empty label: %q", got)
	}
	long := ""
	for range 100 {
		long += "鍵"
	}
	if got := clampLabel(long, ""); len([]rune(got)) != maxLabel {
		t.Errorf("label not clamped to %d runes: %d", maxLabel, len([]rune(got)))
	}
}
