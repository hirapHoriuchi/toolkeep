// Package tokens issues and verifies personal access tokens: bearer tokens an
// administrator issues for a user, or for themselves, to add with the gateway's URL to
// an MCP client that then never signs in to a browser. A token acts as its user with
// exactly the user's access, so policies and the audit log apply unchanged. Tokens
// always expire, can be revoked by administrators, and stop working at once when the
// user is disabled or their password or second factors are reset. Only their hashes
// are stored.
package tokens

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/hirapHoriuchi/toolkeep/internal/oauthserver"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
)

// Prefix starts every personal access token. It tells them apart from OAuth access
// tokens without a database lookup, and lets secret scanners recognise leaked ones.
const Prefix = "tkp_"

const (
	// maxPerUser bounds how many tokens one user may hold.
	maxPerUser = 20
	// maxNameLen bounds a token's name, in characters.
	maxNameLen = 100
	// touchInterval is how often last-used times are written, so busy clients do not
	// turn every MCP request into a database write.
	touchInterval = 5 * time.Minute
	// DefaultDays is the lifetime offered first when the configured maximum allows it.
	DefaultDays = 30
	day         = 24 * time.Hour
)

// dayChoices are the lifetimes offered, cut at the configured maximum.
var dayChoices = []int{7, 30, 90, 180, 365}

// Errors from Issue.
var (
	ErrTurnedOff   = errors.New("personal access tokens are turned off")
	ErrInvalidName = errors.New("give the token a name of 1 to 100 characters, without control characters")
	ErrInvalidDays = errors.New("choose one of the offered lifetimes")
)

// Options configures the Service.
type Options struct {
	Store *store.Store
	// MCPURL is the gateway's MCP endpoint, handed to users with their token.
	MCPURL string
	// MaxAge is the longest lifetime a token may have; zero turns tokens off. Lowering
	// it also shortens tokens issued before.
	MaxAge time.Duration
	Logger *slog.Logger
}

// Service issues and verifies personal access tokens.
type Service struct {
	opts Options
}

// New creates the Service.
func New(opts Options) *Service { return &Service{opts: opts} }

// Enabled reports whether tokens may be issued and used.
func (s *Service) Enabled() bool { return s.opts.MaxAge > 0 }

// MCPURL is the endpoint clients connect to with a token.
func (s *Service) MCPURL() string { return s.opts.MCPURL }

// Days lists the lifetimes offered: the standard choices below the maximum, and the
// maximum itself.
func (s *Service) Days() []int {
	maxDays := int(s.opts.MaxAge / day)
	var out []int
	for _, d := range dayChoices {
		if d < maxDays {
			out = append(out, d)
		}
	}
	return append(out, max(maxDays, 1))
}

// Issue creates a token for a user and returns it together with the token itself, which
// is not stored and cannot be shown again. The store refuses root and disabled users.
func (s *Service) Issue(ctx context.Context, userID, name string, days int) (store.PersonalToken, string, error) {
	if !s.Enabled() {
		return store.PersonalToken{}, "", ErrTurnedOff
	}
	name = strings.TrimSpace(name)
	if !validName(name) {
		return store.PersonalToken{}, "", ErrInvalidName
	}
	if !slices.Contains(s.Days(), days) {
		return store.PersonalToken{}, "", ErrInvalidDays
	}
	token := Prefix + secret.NewToken()
	t, err := s.opts.Store.CreatePersonalToken(ctx, userID, name, secret.Hash(token), time.Duration(days)*day, maxPerUser)
	if err != nil {
		return store.PersonalToken{}, "", err
	}
	s.opts.Logger.Info("personal access token issued", "user", userID, "token", t.ID)
	return t, token, nil
}

// validName accepts 1 to maxNameLen characters without control or formatting
// characters (which could break lines or reorder text in lists and the audit log).
func validName(name string) bool {
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxNameLen {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}

// Owns reports whether token has the form of a personal access token.
func (s *Service) Owns(token string) bool { return strings.HasPrefix(token, Prefix) }

// Verify checks a personal access token for the MCP endpoint. Like OAuth access tokens
// it is looked up on every request, so revoking it or disabling its user takes effect
// on the very next one.
func (s *Service) Verify(ctx context.Context, token string) (*auth.TokenInfo, error) {
	if !s.Enabled() {
		return nil, auth.ErrInvalidToken
	}
	t, err := s.opts.Store.LookupPersonalToken(ctx, secret.Hash(token))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, auth.ErrInvalidToken
	case err != nil:
		return nil, err
	}
	exp := s.Expiry(t)
	if !exp.After(time.Now()) {
		return nil, auth.ErrInvalidToken
	}
	if t.LastUsedAt == nil || time.Since(*t.LastUsedAt) >= touchInterval {
		if err := s.opts.Store.TouchPersonalToken(ctx, t.ID); err != nil {
			s.opts.Logger.Warn("recording personal token use failed", "err", err)
		}
	}
	return &auth.TokenInfo{UserID: t.UserID, Expiration: exp, Scopes: []string{oauthserver.Scope}}, nil
}

// Expiry is when a token stops working: its own expiry, or earlier if the maximum
// lifetime was lowered after it was issued.
func (s *Service) Expiry(t store.PersonalToken) time.Time {
	if limit := t.CreatedAt.Add(s.opts.MaxAge); limit.Before(t.ExpiresAt) {
		return limit
	}
	return t.ExpiresAt
}
