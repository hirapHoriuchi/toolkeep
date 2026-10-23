package webauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"drawbridge/internal/secret"
	"drawbridge/internal/store"
)

// IssuerFor returns the OIDC issuer for a provider preset. For Microsoft, tenant is the
// directory (tenant) ID; pinning it means only accounts of that organisation can sign in.
// allowHTTP permits a plain-http issuer, for test identity providers only.
func IssuerFor(kind, tenant, issuer string, allowHTTP bool) (string, error) {
	switch kind {
	case store.ProviderGoogle:
		return "https://accounts.google.com", nil
	case store.ProviderMicrosoft:
		if tenant == "" || strings.ContainsAny(tenant, "/?#") || tenant == "common" || tenant == "organizations" || tenant == "consumers" {
			return "", errors.New("microsoft: a specific tenant ID is required")
		}
		return "https://login.microsoftonline.com/" + tenant + "/v2.0", nil
	case store.ProviderOIDC:
		if !strings.HasPrefix(issuer, "https://") && !(allowHTTP && strings.HasPrefix(issuer, "http://")) {
			return "", errors.New("oidc: the issuer must be an https URL")
		}
		return strings.TrimRight(issuer, "/"), nil
	default:
		return "", fmt.Errorf("unknown provider kind %q", kind)
	}
}

// oidcDiscoveryTTL bounds how long a provider's discovered configuration is reused.
const oidcDiscoveryTTL = time.Hour

type oidcClient struct {
	provider *oidc.Provider
	fetched  time.Time
	issuer   string
}

func (s *Service) oidcFor(ctx context.Context, p store.Provider) (*oidc.Provider, error) {
	s.oidcMu.Lock()
	c, ok := s.oidcCache[p.ID]
	s.oidcMu.Unlock()
	if ok && c.issuer == p.Issuer && time.Since(c.fetched) < oidcDiscoveryTTL {
		return c.provider, nil
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, s.opts.HTTPClient), p.Issuer)
	if err != nil {
		return nil, err
	}
	s.oidcMu.Lock()
	s.oidcCache[p.ID] = &oidcClient{provider: provider, fetched: time.Now(), issuer: p.Issuer}
	s.oidcMu.Unlock()
	return provider, nil
}

func (s *Service) oauthConfig(p store.Provider, provider *oidc.Provider) (*oauth2.Config, error) {
	clientSecret, err := s.opts.Box.Open(p.ClientSecret, []byte("provider:"+p.ID))
	if err != nil {
		return nil, err
	}
	return &oauth2.Config{
		ClientID:     p.ClientID,
		ClientSecret: string(clientSecret),
		Endpoint:     provider.Endpoint(),
		RedirectURL:  s.opts.PublicURL.String() + "/login/sso/callback",
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
	}, nil
}

// SealProviderSecret encrypts an identity provider's client secret for its row.
func (s *Service) SealProviderSecret(id, clientSecret string) []byte {
	return s.opts.Box.Seal([]byte(clientSecret), []byte("provider:"+id))
}

type ssoState struct {
	Provider string `json:"provider"`
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	Next     string `json:"next"`
}

func (s *Service) ssoStart(w http.ResponseWriter, r *http.Request) {
	p, err := s.opts.Store.Provider(r.Context(), r.PathValue("id"))
	if err != nil || !p.Enabled {
		s.opts.UI.Error(w, r, http.StatusNotFound, "err.notfound")
		return
	}
	provider, err := s.oidcFor(r.Context(), p)
	if err != nil {
		s.opts.Logger.Error("identity provider discovery failed", "provider", p.Name, "err", err)
		s.opts.UI.Error(w, r, http.StatusBadGateway, "err.sso")
		return
	}
	conf, err := s.oauthConfig(p, provider)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	st := ssoState{
		Provider: p.ID, State: secret.NewToken(), Nonce: secret.NewToken(),
		Verifier: oauth2.GenerateVerifier(), Next: safeNext(r.PostFormValue("next")),
	}
	if err := s.setSealed(w, ssoCookie, st); err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, conf.AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier)), http.StatusSeeOther)
}

type idClaims struct {
	Email             string `json:"email"`
	EmailVerified     *bool  `json:"email_verified"`
	PreferredUsername string `json:"preferred_username"`
}

func (s *Service) ssoCallback(w http.ResponseWriter, r *http.Request) {
	var st ssoState
	if err := s.takeSealed(w, r, ssoCookie, &st); err != nil || !constantEqual(st.State, r.URL.Query().Get("state")) {
		s.opts.UI.Error(w, r, http.StatusBadRequest, "err.sso")
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		s.opts.Logger.Warn("identity provider returned an error", "error", e, "description", r.URL.Query().Get("error_description"))
		s.opts.UI.Error(w, r, http.StatusUnauthorized, "err.sso")
		return
	}
	p, err := s.opts.Store.Provider(r.Context(), st.Provider)
	if err != nil || !p.Enabled {
		s.opts.UI.Error(w, r, http.StatusBadRequest, "err.sso")
		return
	}
	provider, err := s.oidcFor(r.Context(), p)
	if err != nil {
		s.opts.UI.Error(w, r, http.StatusBadGateway, "err.sso")
		return
	}
	conf, err := s.oauthConfig(p, provider)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ctx := oidc.ClientContext(r.Context(), s.opts.HTTPClient)
	tok, err := conf.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		s.opts.Logger.Warn("code exchange with identity provider failed", "provider", p.Name, "err", err)
		s.opts.UI.Error(w, r, http.StatusUnauthorized, "err.sso")
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idToken, err := provider.Verifier(&oidc.Config{ClientID: p.ClientID}).Verify(ctx, rawID)
	if err != nil || !constantEqual(idToken.Nonce, st.Nonce) {
		s.opts.Logger.Warn("invalid ID token", "provider", p.Name, "err", err)
		s.opts.UI.Error(w, r, http.StatusUnauthorized, "err.sso")
		return
	}
	var claims idClaims
	if err := idToken.Claims(&claims); err != nil {
		s.opts.UI.Error(w, r, http.StatusUnauthorized, "err.sso")
		return
	}
	email, ok := emailFrom(p.Kind, claims)
	if !ok {
		s.opts.UI.Error(w, r, http.StatusForbidden, "err.verified")
		return
	}

	u, err := s.opts.Store.UserByEmail(r.Context(), email)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !u.Active()) {
		s.opts.Logger.Info("sign-in by unregistered or disabled user", "email", email, "provider", p.Name)
		s.opts.UI.Error(w, r, http.StatusForbidden, "err.unknown")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if u.IsRoot {
		s.opts.UI.Error(w, r, http.StatusForbidden, "err.root")
		return
	}
	if err := s.startSession(w, r, u.ID, false); err != nil {
		s.fail(w, r, err)
		return
	}
	s.opts.Logger.Info("user signed in", "user", u.ID, "provider", p.Name)
	http.Redirect(w, r, safeNext(st.Next), http.StatusSeeOther)
}

// emailFrom extracts the address to match against registered users. Google and generic
// OIDC providers must mark it verified. Microsoft Entra ID omits email_verified; there
// the issuer is pinned to one tenant whose addresses the organisation controls.
func emailFrom(kind string, c idClaims) (string, bool) {
	switch kind {
	case store.ProviderMicrosoft:
		if c.Email != "" {
			return c.Email, true
		}
		if strings.Contains(c.PreferredUsername, "@") {
			return c.PreferredUsername, true
		}
		return "", false
	default:
		if c.Email == "" || c.EmailVerified == nil || !*c.EmailVerified {
			return "", false
		}
		return c.Email, true
	}
}
