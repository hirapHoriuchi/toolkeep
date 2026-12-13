package oauthserver

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/ui"
)

type oauthError struct {
	Error       string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

// challengePattern matches an S256 code challenge: base64url of a SHA-256 hash.
var challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// authRequest is a validated authorization request.
type authRequest struct {
	client      store.OAuthClient
	redirectURI string
	state       string
	challenge   string
	params      map[string]string // echoed through the consent form
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.opts.UI.Error(w, r, http.StatusBadRequest, "err.client")
		return
	}
	get := func(k string) string { return r.Form.Get(k) }

	// Until the client and redirect URI are known to be good, errors are shown here
	// rather than redirected, so the endpoint cannot be used as an open redirector.
	client, err := s.client(r.Context(), get("client_id"))
	if err != nil {
		s.opts.UI.Error(w, r, http.StatusBadRequest, "err.client")
		return
	}
	redirectURI := get("redirect_uri")
	if redirectURI == "" && len(client.RedirectURIs) == 1 {
		redirectURI = client.RedirectURIs[0]
	}
	matched := false
	for _, registered := range client.RedirectURIs {
		if redirectMatches(registered, redirectURI) {
			matched = true
			break
		}
	}
	if !matched {
		s.opts.UI.Error(w, r, http.StatusBadRequest, "err.client")
		return
	}

	req := authRequest{client: client, redirectURI: redirectURI, state: get("state"), challenge: get("code_challenge")}
	switch {
	case get("response_type") != "code":
		s.redirectError(w, r, req, "unsupported_response_type", "response_type must be code")
		return
	case get("code_challenge_method") != "S256" || !challengePattern.MatchString(req.challenge):
		s.redirectError(w, r, req, "invalid_request", "PKCE with code_challenge_method S256 is required")
		return
	case get("resource") != "" && !s.isResource(get("resource")):
		s.redirectError(w, r, req, "invalid_target", "resource must be "+s.resource)
		return
	}
	req.params = map[string]string{}
	for _, k := range []string{"client_id", "redirect_uri", "response_type", "state", "code_challenge", "code_challenge_method", "resource", "scope"} {
		if v := get(k); v != "" {
			req.params[k] = v
		}
	}

	user, ok := s.opts.Auth.RequireUser(w, r)
	if !ok {
		return
	}
	if user.IsRoot {
		s.opts.UI.Error(w, r, http.StatusForbidden, "err.root")
		return
	}

	consented, err := s.opts.Store.HasConsent(r.Context(), user.ID, client.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if r.Method == http.MethodPost {
		if get("decision") != "allow" {
			s.redirectError(w, r, req, "access_denied", "the user denied access")
			return
		}
		if err := s.opts.Store.SaveConsent(r.Context(), user.ID, client.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
		consented = true
	}
	if !consented {
		s.showConsent(w, r, req)
		return
	}
	s.issueCode(w, r, req, user.ID)
}

func (s *Server) showConsent(w http.ResponseWriter, r *http.Request, req authRequest) {
	name := req.client.Name
	if name == "" {
		name = req.client.ID
	}
	host := req.redirectURI
	if u, err := url.Parse(req.redirectURI); err == nil && u.Host != "" {
		host = u.Host
	}
	// Approving from a framed or scripted page must not be possible.
	w.Header().Set("X-Frame-Options", "DENY")
	s.opts.UI.Render(w, r, http.StatusOK, "consent", ui.Page{Title: "consent.title", Data: map[string]any{
		"Client": name, "RedirectHost": host, "Params": req.params,
	}})
}

func (s *Server) issueCode(w http.ResponseWriter, r *http.Request, req authRequest, userID string) {
	code := secret.NewToken()
	err := s.opts.Store.SaveCode(r.Context(), secret.Hash(code), store.AuthCode{
		ClientID: req.client.ID, UserID: userID, RedirectURI: req.redirectURI,
		CodeChallenge: req.challenge, Resource: s.resource, Scope: Scope,
	}, codeTTL)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.redirect(w, r, req, url.Values{"code": {code}})
}

func (s *Server) redirectError(w http.ResponseWriter, r *http.Request, req authRequest, code, desc string) {
	s.redirect(w, r, req, url.Values{"error": {code}, "error_description": {desc}})
}

// redirect returns to the client with state and the issuer (RFC 9207, so a client
// talking to several servers can tell responses apart).
func (s *Server) redirect(w http.ResponseWriter, r *http.Request, req authRequest, v url.Values) {
	u, _ := url.Parse(req.redirectURI)
	q := u.Query()
	for k, vals := range v {
		q[k] = vals
	}
	if req.state != "" {
		q.Set("state", req.state)
	}
	q.Set("iss", s.issuer)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *Server) isResource(v string) bool {
	return strings.TrimRight(v, "/") == s.resource
}

func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	s.opts.Logger.Error("authorization failed", "err", err)
	s.opts.UI.Error(w, r, http.StatusInternalServerError, "err.generic")
}
