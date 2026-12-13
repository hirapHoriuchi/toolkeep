package oauthserver

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"regexp"

	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
)

// verifierPattern matches a PKCE code verifier (RFC 7636 §4.1).
var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, oauthError{"invalid_request", "body must be form-encoded"})
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		s.exchangeCode(w, r)
	case "refresh_token":
		s.refresh(w, r)
	default:
		writeJSON(w, http.StatusBadRequest, oauthError{"unsupported_grant_type", ""})
	}
}

func (s *Server) exchangeCode(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm
	verifier := f.Get("code_verifier")
	if !verifierPattern.MatchString(verifier) {
		writeJSON(w, http.StatusBadRequest, oauthError{"invalid_request", "a valid code_verifier is required"})
		return
	}
	code, err := s.opts.Store.ConsumeCode(r.Context(), secret.Hash(f.Get("code")))
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusBadRequest, oauthError{"invalid_grant", "the code is invalid, expired or already used"})
		return
	} else if err != nil {
		s.tokenError(w, err)
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	switch {
	case code.ClientID != f.Get("client_id"):
		writeJSON(w, http.StatusBadRequest, oauthError{"invalid_grant", "the code was issued to another client"})
	case code.RedirectURI != f.Get("redirect_uri"):
		writeJSON(w, http.StatusBadRequest, oauthError{"invalid_grant", "redirect_uri does not match the authorization request"})
	case subtle.ConstantTimeCompare([]byte(challenge), []byte(code.CodeChallenge)) != 1:
		writeJSON(w, http.StatusBadRequest, oauthError{"invalid_grant", "code_verifier does not match"})
	case f.Get("resource") != "" && !s.isResource(f.Get("resource")):
		writeJSON(w, http.StatusBadRequest, oauthError{"invalid_target", "resource must be " + s.resource})
	default:
		g := store.Grant{ID: newUUID(), ClientID: code.ClientID, UserID: code.UserID, Resource: code.Resource, Scope: code.Scope}
		access, refresh := secret.NewToken(), secret.NewToken()
		if err := s.opts.Store.IssueTokens(r.Context(), g, secret.Hash(access), secret.Hash(refresh), accessTokenTTL, refreshTokenTTL); err != nil {
			s.tokenError(w, err)
			return
		}
		s.opts.Logger.Info("access granted", "user", code.UserID, "client", code.ClientID)
		s.opts.Audit.Record(audit.Event{ActorID: code.UserID, Action: "oauth.grant", Target: code.ClientID, Remote: audit.RemoteAddr(r)})
		s.writeTokens(w, access, refresh, g.Scope)
	}
}

func (s *Server) refresh(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm
	access, refresh := secret.NewToken(), secret.NewToken()
	g, err := s.opts.Store.RotateRefresh(r.Context(), secret.Hash(f.Get("refresh_token")),
		secret.Hash(access), secret.Hash(refresh), f.Get("client_id"), accessTokenTTL, refreshTokenTTL)
	switch {
	case errors.Is(err, store.ErrTokenReused):
		s.opts.Logger.Warn("refresh token reused; revoked its token family", "client", f.Get("client_id"))
		s.opts.Audit.Record(audit.Event{Action: "oauth.refresh_reused", Target: f.Get("client_id"), Outcome: audit.Denied, Remote: audit.RemoteAddr(r), Notify: true})
		writeJSON(w, http.StatusBadRequest, oauthError{"invalid_grant", "the refresh token was already used"})
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusBadRequest, oauthError{"invalid_grant", "the refresh token is invalid or expired"})
	case err != nil:
		s.tokenError(w, err)
	default:
		s.writeTokens(w, access, refresh, g.Scope)
	}
}

func (s *Server) writeTokens(w http.ResponseWriter, access, refresh, scope string) {
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    int(accessTokenTTL.Seconds()),
		"refresh_token": refresh,
		"scope":         scope,
	})
}

func (s *Server) tokenError(w http.ResponseWriter, err error) {
	s.opts.Logger.Error("token endpoint failed", "err", err)
	writeJSON(w, http.StatusInternalServerError, oauthError{"server_error", ""})
}

// revoke implements RFC 7009: the response is the same whether or not the token existed.
func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, oauthError{"invalid_request", ""})
		return
	}
	if err := s.opts.Store.RevokeToken(r.Context(), secret.Hash(r.PostForm.Get("token")), r.PostForm.Get("client_id")); err != nil {
		s.tokenError(w, err)
		return
	}
	cors(w)
	w.WriteHeader(http.StatusOK)
}

func newUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
