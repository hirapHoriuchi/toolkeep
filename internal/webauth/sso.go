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

	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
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
		RedirectURL:  s.SSOCallbackURL(),
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
	}, nil
}

// SSOCallbackURL is the redirect URI to register with identity providers.
func (s *Service) SSOCallbackURL() string { return s.opts.PublicURL.String() + "/login/sso/callback" }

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
	// Microsoft Entra ID: idp is set for guests and other external accounts; xms_edov
	// says the domain of email is verified by the tenant.
	IDP                 string `json:"idp"`
	EmailDomainVerified *bool  `json:"xms_edov"`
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
	u, err := s.resolveUser(r, p, idToken.Subject, claims)
	if err != nil {
		s.opts.Logger.Info("single sign-on refused", "provider", p.Name, "reason", err)
		s.record(r, store.User{}, claims.Email, "auth.signin", p.Name, audit.Denied, false)
		s.opts.UI.Error(w, r, http.StatusForbidden, ssoErrorKey(err))
		return
	}
	if err := s.startSession(w, r, u.ID, store.SessionAuthenticated); err != nil {
		s.fail(w, r, err)
		return
	}
	s.opts.Logger.Info("user signed in", "user", u.ID, "provider", p.Name)
	s.record(r, u, "", "auth.signin", p.Name, audit.OK, false)
	http.Redirect(w, r, safeNext(st.Next), http.StatusSeeOther)
}

var (
	errUnverified = errors.New("the identity provider did not vouch for the e-mail address")
	errUnknown    = errors.New("no active registered user")
	errRootSSO    = errors.New("root cannot use single sign-on")
	errRelinked   = errors.New("the user is linked to a different account at this provider")
)

func ssoErrorKey(err error) string {
	switch {
	case errors.Is(err, errUnverified):
		return "err.verified"
	case errors.Is(err, errRootSSO):
		return "err.root"
	default:
		return "err.unknown"
	}
}

// resolveUser maps a verified ID token to a registered user. A provider account that
// signed in before is found by its immutable issuer and subject. Otherwise the user is
// matched by a trustworthy e-mail address and the account is linked to them, so a later
// change of e-mail at the provider cannot take over another user.
func (s *Service) resolveUser(r *http.Request, p store.Provider, subject string, c idClaims) (store.User, error) {
	ctx := r.Context()
	u, err := s.opts.Store.UserByIdentity(ctx, p.Issuer, subject)
	switch {
	case err == nil:
	case errors.Is(err, store.ErrNotFound):
		email, ok := emailFrom(p.Kind, c)
		if !ok {
			return store.User{}, errUnverified
		}
		if u, err = s.opts.Store.UserByEmail(ctx, email); errors.Is(err, store.ErrNotFound) {
			return store.User{}, fmt.Errorf("%w: %s", errUnknown, email)
		} else if err != nil {
			return store.User{}, err
		}
		if u.IsRoot {
			return store.User{}, errRootSSO
		}
		switch err := s.opts.Store.LinkIdentity(ctx, u.ID, p.Issuer, subject); {
		case errors.Is(err, store.ErrIdentityMismatch), errors.Is(err, store.ErrConflict):
			return store.User{}, fmt.Errorf("%w: %s", errRelinked, email)
		case err != nil:
			return store.User{}, err
		}
		s.opts.Logger.Info("linked identity provider account", "user", u.ID, "provider", p.Name)
	default:
		return store.User{}, err
	}
	if u.IsRoot {
		return store.User{}, errRootSSO
	}
	if !u.Active() {
		return store.User{}, fmt.Errorf("%w: %s is disabled", errUnknown, u.Email)
	}
	return u, nil
}

// emailFrom extracts the address to match against registered users on first sign-in.
// Google and generic OIDC providers must mark it verified. For Microsoft Entra ID, which
// has no email_verified, guests and external accounts are refused, and the address is
// taken from email only if the tenant verified its domain, otherwise from the user
// principal name, which for members always uses a verified domain of the tenant.
func emailFrom(kind string, c idClaims) (string, bool) {
	switch kind {
	case store.ProviderMicrosoft:
		if c.IDP != "" {
			return "", false
		}
		if c.Email != "" && c.EmailDomainVerified != nil && *c.EmailDomainVerified {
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
